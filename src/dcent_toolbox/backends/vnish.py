# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""VNish backend — Token auth REST API + RPC."""

from __future__ import annotations

import httpx

from dcent_toolbox.backends import register_backend
from dcent_toolbox.backends.base import _int, _num
from dcent_toolbox.core.miner import (
    FirmwareType, Miner, MinerMake, MinerStatus, PoolConfig,
)
from dcent_toolbox.transport.cgminer_api import (
    get_summary, get_pools as api_get_pools, get_devs,
)
from dcent_toolbox.transport.http import http_get_json, http_post
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.utils.logging import log


@register_backend(
    FirmwareType.VNISH,
    backend_id="vnish",
    transports=("http-rest", "cgminer-rpc", "ssh"),
    capabilities=(
        "detect",
        "inventory",
        "monitoring",
        "pools-read",
        "pools-rw",
        "config-read",
        "config-rw",
        "reboot",
    ),
)
class VNishBackend:
    """Backend for VNish firmware.

    VNish uses a token-based REST API. Login via POST /api/v1/unlock
    with password to get a session token, then use it in subsequent requests.
    Also supports CGMiner API on port 4028.
    """

    async def _login(self, miner: Miner) -> str | None:
        """Authenticate against VNish and return a fresh session token.

        This always hits ``POST /api/v1/unlock`` — it does NOT consult the
        cache. Use :meth:`_get_token` for the cache-aware path. The fresh
        token is written through to ``miner.session_token`` so it is reused
        across subsequent calls.
        """
        passwd = miner.credentials[1] if miner.credentials else "admin"
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(
                    f"http://{miner.ip}/api/v1/unlock",
                    json={"pw": passwd},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    token = data.get("token")
                    if token:
                        miner.session_token = token
                        return token
        except (httpx.HTTPError, OSError, KeyError, ValueError):
            pass
        return None

    async def _get_token(self, miner: Miner) -> str | None:
        """Return a usable VNish API token, reusing the cached one if present.

        VNish previously re-logged-in on every call, which risks the API's
        rate-limit / lockout. We now cache the token on ``miner.session_token``
        and reuse it. A login only happens on a cold miner (no cached token)
        or when :meth:`_authed_request` detects the token expired (401) and
        forces a refresh via :meth:`_login`.
        """
        if miner.session_token:
            return miner.session_token
        return await self._login(miner)

    async def _authed_request(
        self,
        miner: Miner,
        method: str,
        path: str,
        *,
        json: dict | None = None,
        timeout: float = 5.0,
    ) -> httpx.Response | None:
        """Issue an authenticated VNish request, reusing the cached token.

        Token lifecycle (the BT-6 contract):

        * Reuse ``miner.session_token`` if present (no re-login).
        * If there is no token at all, log in once, cache it, and use it.
        * If the request comes back 401 (token expired / revoked), re-login
          exactly ONCE, refresh ``miner.session_token``, and retry the request.
          A second 401 is surfaced to the caller (it is an auth/credential
          problem, not a stale-token problem, so retrying again is pointless).

        Returns the :class:`httpx.Response`, or ``None`` on transport failure
        or when no token could be obtained at all.
        """
        token = await self._get_token(miner)
        if not token:
            return None

        url = f"http://{miner.ip}{path}"

        async def _send(bearer: str) -> httpx.Response | None:
            try:
                async with httpx.AsyncClient(timeout=timeout) as client:
                    return await client.request(
                        method,
                        url,
                        headers={"Authorization": f"Bearer {bearer}"},
                        json=json,
                    )
            except (httpx.HTTPError, OSError):
                return None

        resp = await _send(token)

        # Transparent single re-login on an expired/invalid token.
        if resp is not None and resp.status_code == 401:
            # Drop the stale token and force exactly one re-login + retry.
            miner.session_token = ""
            fresh = await self._login(miner)
            if not fresh:
                return resp  # could not re-auth — surface the 401
            resp = await _send(fresh)

        return resp

    async def get_info(self, miner: Miner) -> Miner:
        miner.make = MinerMake.BITMAIN

        resp = await self._authed_request(miner, "GET", "/api/v1/info")
        if resp is not None and resp.status_code == 200:
            try:
                data = resp.json()
                miner.model = data.get("model", miner.model)
                miner.firmware_version = data.get("firmware", {}).get("version", "")
                miner.hostname = data.get("hostname", "")
                miner.mac = data.get("mac", "")
            except (ValueError, AttributeError):
                pass

        return miner

    async def get_status(self, miner: Miner) -> MinerStatus:
        status = MinerStatus()

        # Try VNish REST API first
        resp = await self._authed_request(miner, "GET", "/api/v1/summary")
        if resp is not None and resp.status_code == 200:
            try:
                data = resp.json()
                status.hashrate_ghs = float(data.get("hashrate", 0)) / 1e9
                status.accepted = int(data.get("accepted", 0))
                status.rejected = int(data.get("rejected", 0))
                status.hw_errors = int(data.get("hw_errors", 0))
                status.uptime = int(data.get("uptime", 0))
                status.power_w = float(data.get("power", 0))

                for chain in data.get("chains", []):
                    temp = float(chain.get("temp", 0))
                    if temp > 0:
                        status.temps.append(temp)

                for fan in data.get("fans", []):
                    speed = int(fan.get("rpm", 0))
                    if speed > 0:
                        status.fan_speeds.append(speed)
                return status
            except (ValueError, AttributeError):
                pass

        # Fallback to CGMiner API
        summary = await get_summary(miner.ip)
        if summary:
            s = summary.get("SUMMARY", [{}])
            s = s[0] if isinstance(s, list) and s else s
            if isinstance(s, dict):
                status.hashrate_ghs = _num(s, "GHS 5s")
                status.accepted = _int(s, "Accepted")
                status.rejected = _int(s, "Rejected")
                status.hw_errors = _int(s, "Hardware Errors")

        return status

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        # Try VNish API first
        resp = await self._authed_request(miner, "GET", "/api/v1/pools")
        if resp is not None and resp.status_code == 200:
            try:
                data = resp.json()
                pools = []
                for p in data.get("pools", []):
                    pools.append(PoolConfig(
                        url=p.get("url", ""),
                        worker=p.get("user", ""),
                        password=p.get("pass", ""),
                    ))
                return pools
            except (ValueError, AttributeError):
                pass

        # Fallback to CGMiner API
        data = await api_get_pools(miner.ip)
        if data:
            return [
                PoolConfig(
                    url=p.get("URL", ""),
                    worker=p.get("User", ""),
                    password=p.get("Pass", ""),
                )
                for p in data.get("POOLS", [])
            ]
        return []

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        pool_data = [
            {"url": p.url, "user": p.worker, "pass": p.password}
            for p in pools
        ]
        resp = await self._authed_request(
            miner, "POST", "/api/v1/pools",
            json={"pools": pool_data},
            timeout=10.0,
        )
        return resp is not None and resp.status_code == 200

    async def reboot(self, miner: Miner) -> bool:
        resp = await self._authed_request(
            miner, "POST", "/api/v1/system/reboot", timeout=10.0,
        )
        if resp is not None and resp.status_code == 200:
            return True

        # SSH fallback
        cred = miner.credentials or ("root", "admin")
        result = await ssh_command(miner.ip, cred[0], cred[1], "reboot", timeout=5.0)
        return result is not None

    async def get_logs(self, miner: Miner) -> str:
        cred = miner.credentials or ("root", "admin")
        result = await ssh_command(
            miner.ip, cred[0], cred[1],
            "tail -100 /var/log/messages 2>/dev/null",
        )
        return result or ""

    async def get_config(self, miner: Miner, key: str) -> str | None:
        resp = await self._authed_request(miner, "GET", "/api/v1/settings")
        if resp is not None and resp.status_code == 200:
            try:
                data = resp.json()
                return str(data.get(key, ""))
            except (ValueError, AttributeError):
                pass
        return None

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        resp = await self._authed_request(
            miner, "POST", "/api/v1/settings",
            json={key: value},
            timeout=10.0,
        )
        return resp is not None and resp.status_code == 200
