# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""DCENTos backend — our own REST API."""

from __future__ import annotations

from typing import Any

from dcent_toolbox.backends import register_backend
from dcent_toolbox.backends.base import _int, _num
from dcent_toolbox.core.miner import (
    FirmwareType, Miner, MinerMake, MinerStatus, PoolConfig,
)
from dcent_toolbox.transport.http import (
    auth_status_password_set,
    http_get_json,
    http_post,
    issue_bearer_session,
)
from dcent_toolbox.transport.ssh import ssh_command

SHARED_KEY_ALIASES = {
    "hostname": "network.hostname",
    "network.hostname": "network.hostname",
    "pool_url": "primaryPool.url",
    "primary_pool.url": "primaryPool.url",
    "primaryPool.url": "primaryPool.url",
    "worker": "primaryPool.worker",
    "primary_pool.worker": "primaryPool.worker",
    "primaryPool.worker": "primaryPool.worker",
    "primary_pool.password": "primaryPool.password",
    "primaryPool.password": "primaryPool.password",
    "frequency": "mining.frequencyMhz",
    "frequency_mhz": "mining.frequencyMhz",
    "mining.frequency_mhz": "mining.frequencyMhz",
    "mining.frequencyMhz": "mining.frequencyMhz",
    "voltage_mv": "mining.voltageMv",
    "mining.voltage_mv": "mining.voltageMv",
    "mining.voltageMv": "mining.voltageMv",
    "mining.enabled": "mining.enabled",
    "target_temp_c": "thermal.targetTempC",
    "thermal.target_temp_c": "thermal.targetTempC",
    "thermal.targetTempC": "thermal.targetTempC",
    "manual_fan_speed_pct": "thermal.manualFanSpeedPct",
    "thermal.manual_fan_speed_pct": "thermal.manualFanSpeedPct",
    "thermal.manualFanSpeedPct": "thermal.manualFanSpeedPct",
    "metrics_require_auth": "auth.metricsRequireAuth",
    "auth.metrics_require_auth": "auth.metricsRequireAuth",
    "auth.metricsRequireAuth": "auth.metricsRequireAuth",
    "allow_unsigned_ota": "auth.allowUnsignedOta",
    "auth.allow_unsigned_ota": "auth.allowUnsignedOta",
    "auth.allowUnsignedOta": "auth.allowUnsignedOta",
    "network.wifi_password": "network.wifiPassword",
    "network.wifiPassword": "network.wifiPassword",
}


def _resolve_shared_key(key: str) -> str | None:
    return SHARED_KEY_ALIASES.get(key, key if "." in key else None)


def _nested_get(data: dict[str, Any], path: str) -> Any:
    current: Any = data
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _nested_patch(path: str, value: Any) -> dict[str, Any]:
    parts = path.split(".")
    patch: dict[str, Any] = {}
    current = patch
    for part in parts[:-1]:
        next_obj: dict[str, Any] = {}
        current[part] = next_obj
        current = next_obj
    current[parts[-1]] = value
    return patch


def _parse_value(value: str) -> Any:
    lowered = value.lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    try:
        return int(value)
    except ValueError:
        try:
            return float(value)
        except ValueError:
            return value


@register_backend(
    FirmwareType.DCENTOS,
    backend_id="dcentos",
    transports=("http-rest", "ssh"),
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
class DCENTosBackend:
    """Backend for DCENTos firmware.

    Uses our REST API (dcentrald). Falls back to SSH for operations
    not yet exposed via API.
    """

    async def _auth_headers(self, miner: Miner, *, for_write: bool = False) -> dict[str, str]:
        headers = {"X-Requested-With": "XMLHttpRequest"}
        status = await http_get_json(f"http://{miner.ip}/api/auth/status", timeout=5.0)
        if not auth_status_password_set(status):
            return headers
        if not miner.session_token:
            if not miner.owner_password:
                if not for_write:
                    # A2a-2: a READ must not hard-require --password. Return
                    # best-effort plain headers; if the endpoint actually demands
                    # auth the server returns 401 and http_get_json degrades to
                    # None (graceful) instead of raising on a public metrics read.
                    return headers
                raise RuntimeError(
                    "Owner password required for protected DCENT_OS actions. Pass --password.",
                )
            token = await issue_bearer_session(
                miner.ip,
                miner.owner_password,
                label="toolbox-dcentos",
            )
            if not token:
                raise RuntimeError("Failed to create DCENT_OS bearer session")
            miner.session_token = token
        headers["Authorization"] = f"Bearer {miner.session_token}"
        return headers

    async def _get_shared_config(self, miner: Miner):
        return await http_get_json(
            f"http://{miner.ip}/api/config/shared",
            timeout=5.0,
            headers=await self._auth_headers(miner),
        )

    async def get_update_metadata(self, miner: Miner):
        return await http_get_json(
            f"http://{miner.ip}/api/system/update/metadata",
            timeout=5.0,
            headers={"X-Requested-With": "XMLHttpRequest"},
        )

    async def get_info(self, miner: Miner) -> Miner:
        miner.make = MinerMake.BITMAIN

        data = await http_get_json(
            f"http://{miner.ip}/api/system/info",
            timeout=5.0,
            headers=await self._auth_headers(miner),
        )
        if data:
            miner.model = data.get("model", data.get("deviceModel", miner.model))
            miner.firmware_version = data.get("version", "")
            miner.hostname = data.get("hostname", "")
            miner.mac = data.get("mac", data.get("macAddr", ""))
            # A2a-7: refine make from the payload when DCENT_OS reports a vendor;
            # the default above stays BITMAIN (the Antminer S9/S19jPro beta gate).
            _vendor = str(data.get("make") or data.get("vendor") or "").strip().lower()
            if _vendor:
                for _mk in MinerMake:
                    if _vendor in (_mk.name.lower(), str(_mk.value).lower()):
                        miner.make = _mk
                        break
        else:
            # SSH fallback
            cred = miner.credentials or ("root", "dcentral")
            output = await ssh_command(
                miner.ip, cred[0], cred[1],
                'cat /etc/dcentos-version 2>/dev/null',
                timeout=5.0,
            )
            if output:
                miner.firmware_version = output.strip()

        return miner

    async def get_status(self, miner: Miner) -> MinerStatus:
        status = MinerStatus()

        data = await http_get_json(
            f"http://{miner.ip}/api/status",
            timeout=5.0,
            headers=await self._auth_headers(miner),
        )
        if data:
            # Route numeric coercions through base._num/_int so a present-but-
            # null field (a real early-boot / not-yet-hashing dcentrald state)
            # degrades to the default instead of raising TypeError.
            status.hashrate_ghs = _num(data, "hashrate_ghs")
            status.accepted = _int(data, "accepted")
            status.rejected = _int(data, "rejected")
            status.hw_errors = _int(data, "hw_errors")
            status.uptime = _int(data, "uptime")
            status.power_w = _num(data, "power_w")
            # `or []` (not get-default): an explicit JSON null must collapse to an
            # empty list so the declared list type is preserved (A2a-6).
            status.temps = data.get("temps") or []
            status.fan_speeds = data.get("fan_speeds") or []

        return status

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        data = await http_get_json(
            f"http://{miner.ip}/api/pools",
            timeout=5.0,
            headers=await self._auth_headers(miner),
        )
        if data and "pools" in data:
            return [
                PoolConfig(
                    url=p.get("url", ""),
                    worker=p.get("worker", ""),
                    password=p.get("password", ""),
                )
                for p in data["pools"]
            ]
        return []

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        pool_data = [
            {"url": p.url, "worker": p.worker, "password": p.password}
            for p in pools
        ]
        resp = await http_post(
            f"http://{miner.ip}/api/pools",
            json_data={"pools": pool_data},
            timeout=10.0,
            headers=await self._auth_headers(miner, for_write=True),
        )
        return resp is not None and resp.status_code == 200

    async def reboot(self, miner: Miner) -> bool:
        resp = await http_post(
            f"http://{miner.ip}/api/action/reboot",
            timeout=10.0,
            headers=await self._auth_headers(miner, for_write=True),
        )
        if resp and resp.status_code == 200:
            return True

        # SSH fallback
        cred = miner.credentials or ("root", "dcentral")
        result = await ssh_command(miner.ip, cred[0], cred[1], "reboot", timeout=5.0)
        return result is not None

    async def get_logs(self, miner: Miner) -> str:
        data = await http_get_json(
            f"http://{miner.ip}/api/logs",
            timeout=5.0,
            headers=await self._auth_headers(miner),
        )
        if data:
            return data.get("logs", "")

        cred = miner.credentials or ("root", "dcentral")
        result = await ssh_command(
            miner.ip, cred[0], cred[1],
            "journalctl -u dcentrald -n 100 2>/dev/null || tail -100 /var/log/messages",
        )
        return result or ""

    async def get_config(self, miner: Miner, key: str) -> str | None:
        shared_key = _resolve_shared_key(key)
        if shared_key:
            data = await self._get_shared_config(miner)
            if data:
                value = _nested_get(data, shared_key)
                return None if value is None else str(value)
        data = await http_get_json(
            f"http://{miner.ip}/api/config",
            timeout=5.0,
            headers=await self._auth_headers(miner),
        )
        if data:
            return str(data.get(key, ""))
        return None

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        shared_key = _resolve_shared_key(key)
        typed_value = _parse_value(value)
        if shared_key:
            resp = await http_post(
                f"http://{miner.ip}/api/config/shared",
                json_data=_nested_patch(shared_key, typed_value),
                timeout=10.0,
                headers=await self._auth_headers(miner, for_write=True),
            )
            return resp is not None and resp.status_code == 200
        resp = await http_post(
            f"http://{miner.ip}/api/config",
            json_data={key: typed_value},
            timeout=10.0,
            headers=await self._auth_headers(miner, for_write=True),
        )
        return resp is not None and resp.status_code == 200
