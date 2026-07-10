# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Async HTTP client with digest auth support.

Wave-9 perf hardening: the original module created a fresh
``httpx.AsyncClient`` per request (one TCP+TLS handshake per call). A
fleet scan of /24 over digest auth amplified that into hundreds of
ephemeral clients per minute. We now keep a single lazily-constructed
module-level :class:`httpx.AsyncClient` that every call reuses, with an
explicit opt-out via the per-call ``client=None`` parameter for tests
or callers that need an isolated client (e.g. captive cookies).

Constraints honoured:

* No new dependencies.
* The shared client never holds session state across operators — auth
  is always passed per-request (``auth=``), never stored on the
  client, and we never set persistent cookies / headers on the
  singleton.
* Explicit teardown via :func:`close_shared_client`.
"""

from __future__ import annotations

import asyncio
import threading
from typing import Any, Optional

import httpx

# ---------------------------------------------------------------------------
# Shared client singleton — one TCP+TLS pool reused across all callers.
# ---------------------------------------------------------------------------

# Default timeout for the shared client. Individual calls can still
# override per-request via ``timeout=`` on the request method.
_SHARED_CLIENT_TIMEOUT_S: float = 5.0

# Sentinel value distinct from ``None`` so callers can explicitly pass
# ``client=None`` to opt out of the shared pool (legacy per-request
# ephemeral client). ``client=_USE_SHARED`` (the default) routes through
# the shared singleton; ``client=<an AsyncClient>`` uses that instance.
class _UseSharedSentinel:
    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debug only
        return "<USE_SHARED_CLIENT>"


_USE_SHARED: _UseSharedSentinel = _UseSharedSentinel()

_shared_client: Optional[httpx.AsyncClient] = None
_shared_client_loop: Optional[asyncio.AbstractEventLoop] = None
_shared_client_lock: Optional[asyncio.Lock] = None
_shared_client_lock_loop: Optional[asyncio.AbstractEventLoop] = None
# threading.Lock guards the one-time asyncio.Lock creation so the
# check-then-set is race-free across threads (asyncio is single-threaded
# so a plain if-None would be benign there, but a thread-pool caller
# could race the init).  The asyncio.Lock itself is created lazily so
# it always binds to the running event loop (required on Python 3.9).
_shared_client_lock_init: threading.Lock = threading.Lock()


def _get_shared_lock() -> asyncio.Lock:
    """Return the asyncio lock for shared-client creation, creating it once."""
    global _shared_client_lock, _shared_client_lock_loop
    loop = asyncio.get_running_loop()
    if _shared_client_lock is None or _shared_client_lock_loop is not loop:
        with _shared_client_lock_init:
            if _shared_client_lock is None or _shared_client_lock_loop is not loop:
                _shared_client_lock = asyncio.Lock()
                _shared_client_lock_loop = loop
    return _shared_client_lock


async def _get_shared_client() -> httpx.AsyncClient:
    """Return the module-level :class:`httpx.AsyncClient` singleton.

    The first call constructs it; subsequent calls reuse the same
    connection pool. The client carries no auth / cookies / headers —
    every request must pass its own.
    """
    global _shared_client, _shared_client_loop
    loop = asyncio.get_running_loop()
    if (
        _shared_client is not None
        and not _shared_client.is_closed
        and _shared_client_loop is loop
    ):
        return _shared_client
    async with _get_shared_lock():
        # Double-check after acquiring the lock.
        if (
            _shared_client is not None
            and not _shared_client.is_closed
            and _shared_client_loop is loop
        ):
            return _shared_client
        _shared_client = httpx.AsyncClient(
            timeout=_SHARED_CLIENT_TIMEOUT_S,
            follow_redirects=True,
        )
        _shared_client_loop = loop
    return _shared_client


async def close_shared_client() -> None:
    """Tear down the shared client (release the connection pool).

    Safe to call multiple times; no-op if the client was never built or
    has already been closed.
    """
    global _shared_client, _shared_client_loop
    client = _shared_client
    _shared_client = None
    _shared_client_loop = None
    if client is None or client.is_closed:
        return
    try:
        await client.aclose()
    except Exception:
        # Closing a transport must never raise into a teardown path.
        pass


def _build_auth(
    username: str | None,
    password: str | None,
    digest_auth: bool,
) -> httpx.Auth | None:
    if username is None or password is None:
        return None
    if digest_auth:
        return httpx.DigestAuth(username, password)
    return httpx.BasicAuth(username, password)


async def http_get(
    url: str,
    username: str | None = None,
    password: str | None = None,
    timeout: float = 5.0,
    digest_auth: bool = False,
    headers: dict[str, str] | None = None,
    client: httpx.AsyncClient | None | _UseSharedSentinel = _USE_SHARED,
) -> httpx.Response | None:
    """Async HTTP GET with optional digest/basic auth.

    Uses the shared client pool by default. Pass ``client=None`` to opt
    out and get the legacy per-request ``async with`` pattern (useful
    for tests that mock httpx, or for one-shot calls that need an
    isolated client). Pass an explicit ``client=httpx.AsyncClient(...)``
    to use a caller-provided client.
    """
    auth = _build_auth(username, password, digest_auth)
    try:
        if client is None:
            async with httpx.AsyncClient(timeout=timeout) as ephemeral:
                return await ephemeral.get(url, auth=auth, headers=headers)
        if isinstance(client, _UseSharedSentinel):
            shared = await _get_shared_client()
            return await shared.get(
                url,
                auth=auth,
                headers=headers,
                timeout=timeout,
            )
        # Caller-supplied client.
        return await client.get(  # type: ignore[union-attr]
            url, auth=auth, headers=headers, timeout=timeout
        )
    except (httpx.HTTPError, OSError):
        return None


async def http_post(
    url: str,
    data: dict | None = None,
    json_data: dict | None = None,
    files: dict | None = None,
    username: str | None = None,
    password: str | None = None,
    timeout: float = 30.0,
    digest_auth: bool = False,
    headers: dict[str, str] | None = None,
    client: httpx.AsyncClient | None | _UseSharedSentinel = _USE_SHARED,
) -> httpx.Response | None:
    """Async HTTP POST with optional auth and file upload.

    See :func:`http_get` for the ``client`` parameter semantics.
    """
    auth = _build_auth(username, password, digest_auth)
    try:
        if client is None:
            async with httpx.AsyncClient(timeout=timeout) as ephemeral:
                return await ephemeral.post(
                    url,
                    data=data,
                    json=json_data,
                    files=files,
                    auth=auth,
                    headers=headers,
                )
        if isinstance(client, _UseSharedSentinel):
            shared = await _get_shared_client()
            return await shared.post(
                url,
                data=data,
                json=json_data,
                files=files,
                auth=auth,
                headers=headers,
                timeout=timeout,
            )
        return await client.post(  # type: ignore[union-attr]
            url,
            data=data,
            json=json_data,
            files=files,
            auth=auth,
            headers=headers,
            timeout=timeout,
        )
    except (httpx.HTTPError, OSError):
        return None


async def http_delete(
    url: str,
    username: str | None = None,
    password: str | None = None,
    timeout: float = 10.0,
    digest_auth: bool = False,
    headers: dict[str, str] | None = None,
    client: httpx.AsyncClient | None | _UseSharedSentinel = _USE_SHARED,
) -> httpx.Response | None:
    """Async HTTP DELETE with optional auth and headers.

    See :func:`http_get` for the ``client`` parameter semantics.
    """
    auth = _build_auth(username, password, digest_auth)
    try:
        if client is None:
            async with httpx.AsyncClient(timeout=timeout) as ephemeral:
                return await ephemeral.delete(url, auth=auth, headers=headers)
        if isinstance(client, _UseSharedSentinel):
            shared = await _get_shared_client()
            return await shared.delete(
                url,
                auth=auth,
                headers=headers,
                timeout=timeout,
            )
        return await client.delete(  # type: ignore[union-attr]
            url, auth=auth, headers=headers, timeout=timeout
        )
    except (httpx.HTTPError, OSError):
        return None


async def http_get_json(
    url: str,
    username: str | None = None,
    password: str | None = None,
    timeout: float = 5.0,
    digest_auth: bool = False,
    headers: dict[str, str] | None = None,
    client: httpx.AsyncClient | None | _UseSharedSentinel = _USE_SHARED,
) -> dict[str, Any] | None:
    """HTTP GET and parse JSON response."""
    resp = await http_get(
        url,
        username,
        password,
        timeout,
        digest_auth,
        headers,
        client=client,
    )
    if resp and resp.status_code == 200:
        try:
            return resp.json()
        except Exception:
            return None
    return None


def extract_session_token(payload: dict[str, Any] | None) -> str | None:
    """Extract bearer session token from DCENT auth payloads."""
    if not payload:
        return None
    session = payload.get("session")
    if isinstance(session, dict):
        token = session.get("token") or session.get("session_token") or session.get("api_token")
        if isinstance(token, str) and token:
            return token
    for key in ("session_token", "api_token", "token"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def auth_status_password_set(payload: dict[str, Any] | None) -> bool:
    """Normalize auth status password-set field across firmware families."""
    if not payload:
        return False
    return bool(payload.get("passwordSet") or payload.get("password_set"))


async def issue_bearer_session(
    ip: str,
    password: str,
    label: str = "toolbox",
    timeout: float = 10.0,
) -> str | None:
    """Create a bearer session using the shared DCENT auth endpoint."""
    resp = await http_post(
        f"http://{ip}/api/auth/session",
        json_data={"password": password, "label": label},
        timeout=timeout,
        headers={"Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest"},
    )
    if not resp or resp.status_code != 200:
        return None
    try:
        return extract_session_token(resp.json())
    except Exception:
        return None


__all__ = [
    "auth_status_password_set",
    "close_shared_client",
    "extract_session_token",
    "http_delete",
    "http_get",
    "http_get_json",
    "http_post",
    "issue_bearer_session",
]
