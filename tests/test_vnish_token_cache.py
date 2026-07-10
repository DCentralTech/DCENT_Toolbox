"""Offline tests for VNish session-token caching (BT-6).

VNish previously re-logged-in (``POST /api/v1/unlock``) on EVERY backend
call, which risks the AnthillOS API's rate-limit / lockout. The hardening
caches the bearer token on ``miner.session_token`` and reuses it across
calls, re-logging-in exactly once on a 401 (expired/revoked token), then
caching the fresh token.

All tests are offline: ``httpx.AsyncClient`` is monkeypatched with a fake
that records every request and returns scripted responses. No socket is
ever opened and no live miner is contacted.

Contract under test:
* First authed call logs in once and caches the token on the Miner.
* Subsequent calls reuse the cached token — NO second /unlock.
* A 401 triggers exactly ONE re-login + retry; the refreshed token is
  cached. A second 401 is surfaced (no infinite re-login loop).
* Existing VNish methods (get/set pools, reboot, config, info, status)
  keep working through the cached-token path.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from dcent_toolbox.backends import vnish as vnish_mod
from dcent_toolbox.backends.vnish import VNishBackend
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PoolConfig


# ---------------------------------------------------------------------------
# Fake httpx client — records every request, returns scripted responses, and
# tracks how many /unlock (login) calls were made. NEVER opens a socket.
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status_code: int, json_data=None, text: str = "OK"):
        self.status_code = status_code
        self._json = json_data if json_data is not None else {}
        self.text = text
        self.headers = {"content-type": "application/json"}

    def json(self):
        return self._json


class _Recorder:
    """Shared call log across every ``_FakeClient`` instance for one test."""

    def __init__(self):
        # Sequence of (method, url) tuples in call order.
        self.calls: list[tuple[str, str]] = []
        # Responses keyed by (METHOD, path-suffix); value may be a single
        # _FakeResponse or a list consumed in order (for 401-then-200).
        self.scripted: dict[tuple[str, str], object] = {}
        # Transport errors keyed the same way (raised instead of returned).
        self.raises: dict[tuple[str, str], BaseException] = {}

    @property
    def login_count(self) -> int:
        return sum(1 for m, url in self.calls if url.endswith("/api/v1/unlock"))

    def _lookup(self, method: str, url: str):
        for (m, suffix), exc in self.raises.items():
            if m == method and url.endswith(suffix):
                raise exc
        for (m, suffix), val in self.scripted.items():
            if m == method and url.endswith(suffix):
                if isinstance(val, list):
                    if not val:
                        return _FakeResponse(200, {})
                    return val.pop(0)
                return val
        # Default: 200 with empty JSON.
        return _FakeResponse(200, {})


class _FakeClient:
    """Stand-in for ``httpx.AsyncClient`` used as an async context manager."""

    recorder: _Recorder | None = None

    def __init__(self, **kwargs):
        self.kwargs = kwargs

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def _record_and_respond(self, method: str, url: str):
        rec = _FakeClient.recorder
        assert rec is not None, "test must set _FakeClient.recorder"
        rec.calls.append((method, url))
        return rec._lookup(method, url)

    async def post(self, url, *, json=None, **kwargs):
        return self._record_and_respond("POST", url)

    async def get(self, url, **kwargs):
        return self._record_and_respond("GET", url)

    async def request(self, method, url, *, headers=None, json=None, **kwargs):
        return self._record_and_respond(method, url)


@pytest.fixture
def recorder(monkeypatch):
    rec = _Recorder()
    _FakeClient.recorder = rec
    monkeypatch.setattr(vnish_mod.httpx, "AsyncClient", _FakeClient)
    yield rec
    _FakeClient.recorder = None


def _miner(token: str = "") -> Miner:
    return Miner(
        ip="10.0.0.42",
        make=MinerMake.BITMAIN,
        firmware=FirmwareType.VNISH,
        credentials=("root", "hunter2"),
        session_token=token,
    )


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# First call logs in + caches; subsequent calls reuse the cached token.
# ---------------------------------------------------------------------------


def test_first_call_logs_in_and_caches_token(recorder):
    recorder.scripted[("POST", "/api/v1/unlock")] = _FakeResponse(
        200, {"token": "TKN-1"}
    )
    recorder.scripted[("GET", "/api/v1/info")] = _FakeResponse(
        200, {"model": "S19j Pro", "firmware": {"version": "1.2.7"}, "mac": "aa:bb"}
    )

    miner = _miner()
    backend = VNishBackend()
    out = _run(backend.get_info(miner))

    assert recorder.login_count == 1
    assert miner.session_token == "TKN-1"  # token cached on the Miner
    assert out.model == "S19j Pro"
    assert out.firmware_version == "1.2.7"


def test_subsequent_calls_reuse_cached_token_no_relogin(recorder):
    # Cache already populated — no /unlock should ever be issued.
    recorder.scripted[("GET", "/api/v1/info")] = _FakeResponse(200, {})
    recorder.scripted[("GET", "/api/v1/summary")] = _FakeResponse(
        200, {"hashrate": 1e13}
    )
    recorder.scripted[("GET", "/api/v1/pools")] = _FakeResponse(200, {"pools": []})

    miner = _miner(token="CACHED")
    backend = VNishBackend()

    _run(backend.get_info(miner))
    _run(backend.get_status(miner))
    _run(backend.get_pools(miner))

    assert recorder.login_count == 0  # cached token reused throughout
    assert miner.session_token == "CACHED"


def test_cold_then_warm_logs_in_exactly_once(recorder):
    recorder.scripted[("POST", "/api/v1/unlock")] = _FakeResponse(
        200, {"token": "TKN-COLD"}
    )
    recorder.scripted[("GET", "/api/v1/info")] = _FakeResponse(200, {})
    recorder.scripted[("GET", "/api/v1/pools")] = _FakeResponse(200, {"pools": []})

    miner = _miner()  # cold — no cached token
    backend = VNishBackend()

    _run(backend.get_info(miner))      # logs in -> caches TKN-COLD
    _run(backend.get_pools(miner))     # reuses cache

    assert recorder.login_count == 1
    assert miner.session_token == "TKN-COLD"


# ---------------------------------------------------------------------------
# 401 -> transparent single re-login + retry, cached token refreshed.
# ---------------------------------------------------------------------------


def test_401_triggers_exactly_one_relogin_and_retry(recorder):
    # Stale cached token. First info GET returns 401, retry returns 200.
    recorder.scripted[("GET", "/api/v1/info")] = [
        _FakeResponse(401, text="token expired"),
        _FakeResponse(200, {"model": "S21", "firmware": {"version": "1.2.8"}}),
    ]
    recorder.scripted[("POST", "/api/v1/unlock")] = _FakeResponse(
        200, {"token": "FRESH"}
    )

    miner = _miner(token="STALE")
    backend = VNishBackend()
    out = _run(backend.get_info(miner))

    # Exactly one re-login fired on the 401.
    assert recorder.login_count == 1
    # The fresh token replaced the stale one in the cache.
    assert miner.session_token == "FRESH"
    # The retry succeeded and parsed.
    assert out.model == "S21"
    # Call order: GET(401) -> POST /unlock -> GET(200).
    methods = [(m, url.rsplit("/api/v1", 1)[-1]) for m, url in recorder.calls]
    assert methods == [
        ("GET", "/info"),
        ("POST", "/unlock"),
        ("GET", "/info"),
    ]


def test_second_401_is_surfaced_no_infinite_relogin(recorder):
    # Both the initial request and the post-relogin retry return 401 (e.g.
    # the password itself is wrong). We must NOT loop forever re-logging-in.
    recorder.scripted[("GET", "/api/v1/info")] = _FakeResponse(401)
    recorder.scripted[("POST", "/api/v1/unlock")] = _FakeResponse(
        200, {"token": "FRESH-BUT-USELESS"}
    )

    miner = _miner(token="STALE")
    backend = VNishBackend()
    _run(backend.get_info(miner))

    # Exactly one re-login attempt — not a loop.
    assert recorder.login_count == 1
    # Two GETs (original + single retry), one /unlock between.
    get_calls = [c for c in recorder.calls if c[0] == "GET"]
    assert len(get_calls) == 2


def test_401_with_failed_relogin_surfaces_401_without_token_clobber(recorder):
    # 401, then the re-login itself fails (no token in response). The method
    # degrades gracefully (info unchanged) and does not retry the GET again.
    recorder.scripted[("GET", "/api/v1/info")] = _FakeResponse(401)
    recorder.scripted[("POST", "/api/v1/unlock")] = _FakeResponse(200, {})  # no token

    miner = _miner(token="STALE")
    backend = VNishBackend()
    out = _run(backend.get_info(miner))

    assert recorder.login_count == 1
    # Stale token was dropped when the 401 was seen.
    assert miner.session_token == ""
    # No crash; model untouched.
    assert out.model == ""
    get_calls = [c for c in recorder.calls if c[0] == "GET"]
    assert len(get_calls) == 1  # no second retry after a failed re-login


# ---------------------------------------------------------------------------
# Existing methods keep working through the cached-token path.
# ---------------------------------------------------------------------------


def test_set_pools_uses_cached_token(recorder):
    recorder.scripted[("POST", "/api/v1/pools")] = _FakeResponse(200, {})
    miner = _miner(token="CACHED")
    backend = VNishBackend()

    ok = _run(backend.set_pools(miner, [PoolConfig("stratum+tcp://x:3333", "w", "p")]))

    assert ok is True
    assert recorder.login_count == 0
    assert ("POST", "http://10.0.0.42/api/v1/pools") in recorder.calls


def test_set_config_uses_cached_token(recorder):
    recorder.scripted[("POST", "/api/v1/settings")] = _FakeResponse(200, {})
    miner = _miner(token="CACHED")
    backend = VNishBackend()

    ok = _run(backend.set_config(miner, "fan_mode", "auto"))

    assert ok is True
    assert recorder.login_count == 0


def test_get_config_uses_cached_token(recorder):
    recorder.scripted[("GET", "/api/v1/settings")] = _FakeResponse(
        200, {"fan_mode": "manual"}
    )
    miner = _miner(token="CACHED")
    backend = VNishBackend()

    val = _run(backend.get_config(miner, "fan_mode"))

    assert val == "manual"
    assert recorder.login_count == 0


def test_reboot_uses_cached_token_no_relogin(recorder):
    recorder.scripted[("POST", "/api/v1/system/reboot")] = _FakeResponse(200, {})
    miner = _miner(token="CACHED")
    backend = VNishBackend()

    ok = _run(backend.reboot(miner))

    assert ok is True
    assert recorder.login_count == 0


def test_set_pools_401_relogin_then_succeeds(recorder):
    # A write path that hits an expired token must transparently re-login
    # once and succeed on retry — proving the cache-refresh works for writes.
    recorder.scripted[("POST", "/api/v1/pools")] = [
        _FakeResponse(401),
        _FakeResponse(200, {}),
    ]
    recorder.scripted[("POST", "/api/v1/unlock")] = _FakeResponse(
        200, {"token": "FRESH-W"}
    )

    miner = _miner(token="STALE")
    backend = VNishBackend()
    ok = _run(backend.set_pools(miner, [PoolConfig("stratum+tcp://x:3333", "w", "p")]))

    assert ok is True
    assert recorder.login_count == 1
    assert miner.session_token == "FRESH-W"


# ---------------------------------------------------------------------------
# Cold-miner / failure-path robustness.
# ---------------------------------------------------------------------------


def test_no_token_obtainable_returns_falsey_without_crash(recorder):
    # Login fails outright (non-200) -> no token. Methods degrade, not crash.
    recorder.scripted[("POST", "/api/v1/unlock")] = _FakeResponse(403, text="locked")

    miner = _miner()  # cold
    backend = VNishBackend()

    # set_pools / set_config / get_config must fail-closed, never crash.
    assert _run(backend.set_pools(miner, [])) is False
    assert _run(backend.set_config(miner, "k", "v")) is False
    assert _run(backend.get_config(miner, "k")) is None
    # Cache stays empty.
    assert miner.session_token == ""


def test_login_transport_error_yields_no_token(recorder):
    recorder.raises[("POST", "/api/v1/unlock")] = httpx.ConnectError("boom")
    miner = _miner()
    backend = VNishBackend()

    token = _run(backend._get_token(miner))
    assert token is None
    assert miner.session_token == ""


def test_get_token_returns_cached_without_network(recorder):
    miner = _miner(token="ALREADY")
    backend = VNishBackend()

    token = _run(backend._get_token(miner))

    assert token == "ALREADY"
    assert recorder.login_count == 0  # cached path never touches the network
