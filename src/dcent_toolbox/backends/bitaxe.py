# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BitAxe backend — AxeOS HTTP REST API.

The live REST surface covers status / pools / config / reboot / backup /
restore / firmware OTA, plus the AxeOS settings + tuning + onboarding
endpoints: ``PATCH /api/system`` (canonical settings write — frequency /
coreVoltage / fanspeed / autofanspeed / ...), ``GET /api/system/asic`` (ASIC
option lists for tuning bounds), ``GET /api/system/statistics`` (chart
series), ``POST|GET /api/system/identify`` (locate / blink), and
``GET /wifi/scan`` (onboarding). Those settings/tuning/onboarding calls return
a structured :class:`AxeApiResult` (load-bearing ``status`` + parsed ``data``)
rather than a bare bool, mirroring the WhatsMiner ``OpOutcome`` convention.

In addition to the live REST surface, this backend owns two BitAxe-completion
features:

* **AxeOS web-UI OTA** — ``POST /api/system/OTAWWW`` uploads the packed
  web UI (``www.bin``) the same way ``/api/system/OTA`` uploads the
  firmware image. Like the firmware path it is honest about proof: a
  generic HTTP 200 is ``upload_accepted`` (the web asset was accepted by
  the upload handler), NOT verified — boot / served-version proof is a
  separate, stronger fact the upload alone never establishes. Ambiguous
  outcomes (timeout / connection loss after the bytes left) fail closed to
  ``unknown_after_upload`` rather than claiming success.

* **config.cvs / NVS manufacturing data** — :func:`generate_config_cvs`
  emits the ESP-IDF NVS-partition CSV (``key,type,encoding,value`` with a
  ``main`` namespace) that AxeOS reads its factory/manufacturing data
  from, and :func:`validate_config_cvs` checks a CSV before it is fed to
  ``esptool`` for a clean factory flash. **esptool pin:** the ESP-IDF
  ``nvs_partition_gen.py`` that turns this CSV into a flashable ``.bin``
  ships inside ``esptool``; it must be pinned to ``esptool<=4.9.0`` — the
  5.x line dropped/relocated the bundled ``nvs_partition_gen`` entrypoint,
  so newer esptool silently breaks the CSV→NVS step.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from dcent_toolbox.backends import register_backend
from dcent_toolbox.backends.base import _int, _num
from dcent_toolbox.core.miner import (
    FirmwareType, Miner, MinerMake, MinerStatus, PoolConfig,
)
from dcent_toolbox.transport.http import (
    auth_status_password_set,
    http_get,
    http_get_json,
    http_post,
    issue_bearer_session,
)

# ---------------------------------------------------------------------------
# AxeOS REST surface — structured per-op outcome vocabulary
#
# The reads/OTA above already carry their own honest result shapes (Miner /
# MinerStatus dataclasses for reads, the proof-ladder ``(state, message)``
# tuple for OTA). The settings/tuning/onboarding surface added here returns a
# single structured :class:`AxeApiResult` so automation can branch on a
# load-bearing ``status`` field instead of guessing from a bare bool. This
# mirrors the WhatsMiner ``OpOutcome`` convention (W7/W8): ``ok`` is True only
# for :data:`AXE_OK`; every other status is a distinct "why".
# ---------------------------------------------------------------------------
AXE_OK = "ok"
AXE_REJECTED = "rejected"            # the device answered with a non-2xx code
AXE_UNREACHABLE = "unreachable"      # no response (timeout / connection error)
AXE_AUTH_REQUIRED = "auth-required"  # owner password needed but not supplied
AXE_BAD_REQUEST = "bad-request"      # local validation refused before contact

# AxeOS endpoint paths (canonical newer-firmware surface).
SYSTEM_ENDPOINT = "/api/system"
ASIC_ENDPOINT = "/api/system/asic"
STATISTICS_ENDPOINT = "/api/system/statistics"
IDENTIFY_ENDPOINT = "/api/system/identify"
WIFI_SCAN_ENDPOINT = "/wifi/scan"

# Keys AxeOS accepts on PATCH /api/system. Anything outside this set is
# refused locally so a typo never silently writes nothing (or, worse, writes
# an unintended field). Values are passed through with their caller-supplied
# Python types (int/bool/str) — AxeOS expects native JSON types here.
AXE_SETTINGS_KEYS = frozenset(
    {
        "frequency",
        "coreVoltage",
        "fanspeed",
        "autofanspeed",
        "invertfanpolarity",
        "flipscreen",
        "overheat_mode",
        "overclockEnabled",
        "stratumURL",
        "stratumPort",
        "stratumUser",
        "stratumPassword",
        "fallbackStratumURL",
        "fallbackStratumPort",
        "fallbackStratumUser",
        "fallbackStratumPassword",
        "ssid",
        "wifiPass",
        "hostname",
        "display",
        "rotation",
        "displayTimeout",
        "statsFrequency",
        "temptarget",
        "minFanSpeed",
    }
)

# ---------------------------------------------------------------------------
# Proof-ladder vocabulary (shared with transport/ota.py — kept honest).
#
# These are deliberately the SAME tokens the ESP firmware-OTA path emits so
# automation can treat web-UI OTA and firmware OTA identically. A web asset
# upload proves only that the upload handler accepted the bytes; it is NOT a
# served-version proof, a boot proof, a rollback proof, or a mining proof.
# ---------------------------------------------------------------------------
OTAWWW_UPLOAD_ACCEPTED = "upload_accepted"
OTAWWW_UPLOAD_REJECTED = "rejected"
OTAWWW_FAILED_BEFORE_UPLOAD = "failed_before_upload"
OTAWWW_UNKNOWN_AFTER_UPLOAD = "unknown_after_upload"

# AxeOS web-UI OTA endpoint (parallel to /api/system/OTA for firmware).
OTAWWW_ENDPOINT = "/api/system/OTAWWW"

# ---------------------------------------------------------------------------
# config.cvs / NVS manufacturing data
#
# AxeOS stores its manufacturing / factory data in an ESP-IDF NVS partition.
# The source-of-truth artifact is a CSV in the format ESP-IDF's
# ``nvs_partition_gen.py`` consumes:
#
#     key,type,encoding,value
#     main,namespace,,
#     asicfreq,data,u16,485
#     coreVoltage,data,u16,1200
#     ...
#
# The first non-comment row MUST be the namespace declaration. AxeOS reads
# its factory data from the ``main`` namespace.
# ---------------------------------------------------------------------------
CONFIG_CVS_NAMESPACE = "main"
CONFIG_CVS_HEADER = ("key", "type", "encoding", "value")

# Allowed NVS entry types and their valid encodings (subset ESP-IDF accepts
# that AxeOS actually uses). ``namespace`` rows carry an empty encoding.
_NVS_DATA_ENCODINGS = {
    "u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64",
    "string", "hex2bin", "base64",
}
_NVS_FILE_ENCODINGS = {"string", "hex2bin", "base64", "binary"}

# Integer encodings and their inclusive value ranges (used by the validator
# to reject out-of-range manufacturing values before they reach esptool).
_NVS_INT_RANGES = {
    "u8": (0, 0xFF),
    "i8": (-0x80, 0x7F),
    "u16": (0, 0xFFFF),
    "i16": (-0x8000, 0x7FFF),
    "u32": (0, 0xFFFF_FFFF),
    "i32": (-0x8000_0000, 0x7FFF_FFFF),
    "u64": (0, 0xFFFF_FFFF_FFFF_FFFF),
    "i64": (-0x8000_0000_0000_0000, 0x7FFF_FFFF_FFFF_FFFF),
}

# NVS keys are capped at 15 ASCII chars by the ESP-IDF NVS implementation.
_NVS_MAX_KEY_LEN = 15

# Pin: the bundled nvs_partition_gen entrypoint disappeared in esptool 5.x.
ESPTOOL_NVS_PIN = "esptool<=4.9.0"


@dataclass(frozen=True)
class ConfigCvsValidation:
    """Result of validating a config.cvs (NVS CSV) manufacturing file."""

    valid: bool
    message: str
    namespace: str | None = None
    key_count: int = 0
    keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class AxeApiResult:
    """Structured result of an AxeOS REST call (settings / tuning / onboarding).

    ``ok`` is ``True`` only for :data:`AXE_OK`. Automation must branch on the
    ``status`` field — never collapse ``rejected`` / ``unreachable`` /
    ``auth-required`` / ``bad-request`` into a bare success bool. ``data``
    carries the parsed JSON body for read endpoints (ASIC options, statistics,
    wifi scan); it is ``None`` for write endpoints that return no body.
    """

    status: str
    message: str
    endpoint: str = ""
    http_status: int | None = None
    data: Any | None = field(default=None, repr=False)

    @property
    def ok(self) -> bool:
        return self.status == AXE_OK

    def __bool__(self) -> bool:  # so `if result:` matches `.ok`
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "ok": self.ok,
            "message": self.message,
            "endpoint": self.endpoint,
            "http_status": self.http_status,
            "data": self.data,
        }

# Fields to back up from /api/system (writable config)
BITAXE_BACKUP_FIELDS = [
    "stratumURL", "stratumPort", "stratumUser", "stratumPassword",
    "hostname", "wifiSSID",
    "frequency", "coreVoltage",
    "flipscreen", "invertfanpolarity", "autofanspeed", "fanspeed",
    "overheat_mode",
]

# Fields from /api/system/info that are read-only board metadata (saved for reference)
BITAXE_INFO_FIELDS = [
    "ASICModel", "boardVersion", "macAddr", "version",
]

# DCENT_axe-specific fields (may not exist on stock AxeOS)
DCENTAXE_FIELDS = [
    "achievements", "best_diff", "best_diff_string", "best_streak",
    "total_uptime", "lifetime_hashes", "creature",
]

# Read-only fields that should never be written back during restore
BITAXE_READONLY_FIELDS = {
    "ASICModel", "boardVersion", "macAddr", "version",
    "best_diff", "best_diff_string", "best_streak",
    "total_uptime", "lifetime_hashes", "achievements", "creature",
    "_backup_meta",
}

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
    "coreVoltage": "mining.voltageMv",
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
    FirmwareType.BITAXE,
    backend_id="bitaxe",
    transports=("http-rest", "ota"),
    capabilities=(
        "detect",
        "inventory",
        "monitoring",
        "pools-read",
        "pools-rw",
        "config-read",
        "config-rw",
        "reboot",
        "backup",
        "restore",
        "flash-ota",
        "flash-otawww",
        "nvs-gen",
        "settings-patch",
        "asic-options",
        "statistics",
        "identify",
        "wifi-scan",
    ),
)
class BitAxeBackend:
    """Backend for BitAxe (AxeOS) — simple HTTP REST API.

    AxeOS exposes /api/system/info for status and /api/system for config.
    No auth required (home miner, local network).
    """

    async def _auth_headers(self, miner: Miner) -> dict[str, str]:
        headers = {"X-Requested-With": "XMLHttpRequest"}
        status = await http_get_json(f"http://{miner.ip}/api/auth/status", timeout=5.0)
        if not auth_status_password_set(status):
            return headers
        if not miner.session_token:
            if not miner.owner_password:
                raise RuntimeError(
                    "Owner password required for protected BitAxe actions. Pass --password.",
                )
            token = await issue_bearer_session(
                miner.ip,
                miner.owner_password,
                label="toolbox-bitaxe",
            )
            if not token:
                raise RuntimeError("Failed to create BitAxe bearer session")
            miner.session_token = token
        headers["Authorization"] = f"Bearer {miner.session_token}"
        return headers

    async def _get_shared_config(self, miner: Miner) -> dict[str, Any] | None:
        headers = {"X-Requested-With": "XMLHttpRequest"}
        if miner.session_token:
            headers["Authorization"] = f"Bearer {miner.session_token}"
        return await http_get_json(
            f"http://{miner.ip}/api/config/shared",
            timeout=5.0,
            headers=headers,
        )

    async def get_update_metadata(self, miner: Miner) -> dict[str, Any] | None:
        return await http_get_json(
            f"http://{miner.ip}/api/system/update/metadata",
            timeout=5.0,
            headers={"X-Requested-With": "XMLHttpRequest"},
        )

    async def get_info(self, miner: Miner) -> Miner:
        miner.make = MinerMake.BITAXE

        data = await http_get_json(f"http://{miner.ip}/api/system/info", timeout=5.0)
        if data:
            miner.model = data.get("ASICModel", "BitAxe")
            miner.firmware_version = data.get("version", "")
            miner.hostname = data.get("hostname", "")
            miner.mac = data.get("macAddr", "")

        return miner

    async def get_status(self, miner: Miner) -> MinerStatus:
        status = MinerStatus()

        data = await http_get_json(f"http://{miner.ip}/api/system/info", timeout=5.0)
        if data:
            # All numeric coercions route through base._num/_int so a present-
            # but-null field (a real early-boot / not-yet-hashing AxeOS state,
            # e.g. {"hashRate": null, "temp": null}) degrades to the default
            # instead of raising TypeError. Units/scaling unchanged.
            # AxeOS/ESP-Miner reports hashRate in GH/s, NOT MH/s. Authoritative
            # wire: ESP-Miner http_server.c emits hashRate = current_hashrate,
            # which screen.c renders as "Gh/s: %.2f" (and divides by 1000 for
            # TH/s). The old `/1000` treated GH/s as MH/s and under-reported a
            # real device's hashrate by 1000x (a ~1.2 TH/s Gamma stored as 1.2
            # GH/s). Read it as GH/s directly. (Caught by the AxeOS simulator.)
            status.hashrate_ghs = _num(data, "hashRate")  # GH/s on the wire
            status.accepted = _int(data, "sharesAccepted")
            status.rejected = _int(data, "sharesRejected")
            status.uptime = _int(data, "uptimeSeconds")
            status.power_w = _num(data, "power")

            temp = _num(data, "temp")
            if temp > 0:
                status.temps.append(temp)

            # Preserve the fanrpm→fanSpeed fallback, but null-tolerant: a
            # present-but-null "fanrpm" falls through to "fanSpeed".
            fan = (
                _int(data, "fanrpm")
                if data.get("fanrpm") is not None
                else _int(data, "fanSpeed")
            )
            if fan > 0:
                status.fan_speeds.append(fan)

            miner.boards = [{"id": 0, "hashrate_ghs": status.hashrate_ghs, "temp": temp}]

        return status

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        shared = await self._get_shared_config(miner)
        if shared:
            primary = shared.get("primaryPool") or shared.get("primary_pool")
            if isinstance(primary, dict) and primary.get("url"):
                port = primary.get("port")
                full_url = primary["url"]
                if port and str(port) not in full_url.rsplit(":", 1)[-1:]:
                    full_url = f"{full_url}:{port}"
                return [
                    PoolConfig(
                        url=full_url,
                        worker=primary.get("worker", ""),
                        password="***" if primary.get("passwordSet") or primary.get("password_set") else "",
                    ),
                ]
        data = await http_get_json(f"http://{miner.ip}/api/system", timeout=5.0)
        if data:
            url = data.get("stratumURL", "")
            port = data.get("stratumPort", "")
            worker = data.get("stratumUser", "")
            password = data.get("stratumPassword", "x")
            if url:
                full_url = f"stratum+tcp://{url}:{port}" if port else url
                return [PoolConfig(url=full_url, worker=worker, password=password)]
        return []

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        if not pools:
            return False

        pool = pools[0]  # BitAxe only supports one pool
        # Parse URL to extract host and port
        url = pool.url.replace("stratum+tcp://", "").replace("stratum+ssl://", "")
        parts = url.rsplit(":", 1)
        host = parts[0]
        if len(parts) > 1:
            try:
                port = int(parts[1])
            except ValueError as exc:
                # Validate the operator-supplied pool URL at the boundary: a raw
                # int() here would surface a cryptic "invalid literal for int()".
                raise ValueError(
                    f"invalid port {parts[1]!r} in BitAxe pool URL {pool.url!r}"
                ) from exc
        else:
            port = 3333

        headers = await self._auth_headers(miner)
        resp = await http_post(
            f"http://{miner.ip}/api/config/shared",
            json_data={
                "primaryPool": {
                    "url": host,
                    "port": port,
                    "worker": pool.worker,
                    "password": pool.password or "x",
                },
            },
            timeout=10.0,
            headers=headers,
        )
        return resp is not None and resp.status_code == 200

    async def reboot(self, miner: Miner) -> bool:
        headers = await self._auth_headers(miner)
        resp = await http_post(
            f"http://{miner.ip}/api/system/restart",
            timeout=10.0,
            headers=headers,
        )
        return resp is not None and resp.status_code == 200

    async def get_logs(self, miner: Miner) -> str:
        # BitAxe doesn't have a log endpoint
        return ""

    async def get_config(self, miner: Miner, key: str) -> str | None:
        shared_key = _resolve_shared_key(key)
        if shared_key:
            data = await self._get_shared_config(miner)
            if data:
                value = _nested_get(data, shared_key)
                return None if value is None else str(value)
        data = await http_get_json(f"http://{miner.ip}/api/system", timeout=5.0)
        if data:
            return str(data.get(key, ""))
        return None

    async def update_firmware_ota(
        self, miner: Miner, firmware_path: str,
    ) -> tuple[bool, str]:
        """Flash firmware to a BitAxe device via WiFi OTA.

        Args:
            miner: Target miner.
            firmware_path: Path to the .bin firmware file.

        Returns:
            (success, message) tuple.
        """
        from dcent_toolbox.transport.ota import ota_update
        return await ota_update(miner.ip, firmware_path, password=miner.owner_password or None)

    async def update_web_ui_ota(
        self,
        miner: Miner,
        www_path: str,
        *,
        timeout: float = 120.0,
    ) -> tuple[str, str]:
        """Upload the packed AxeOS web UI (``www.bin``) via ``OTAWWW``.

        This is the web-asset sibling of :meth:`update_firmware_ota`. AxeOS
        serves its dashboard from a separate ``www`` partition; the web UI is
        flashed by POSTing the packed ``www.bin`` to ``/api/system/OTAWWW``
        exactly like firmware goes to ``/api/system/OTA``.

        Returns a ``(state, message)`` tuple using the shared proof-ladder
        vocabulary. The mapping is intentionally conservative:

        * ``upload_accepted`` — HTTP 200; the upload handler accepted the web
          asset. This is NOT proof the new UI booted or is being served.
        * ``rejected`` — non-200 response (validation / auth / size).
        * ``unknown_after_upload`` — the bytes left the wire but the response
          never arrived (timeout / connection loss). Fail closed: do not
          claim success.
        * ``failed_before_upload`` — local read error or pre-flight failure;
          nothing was sent.
        """
        path = Path(www_path)
        if not path.exists() or not path.is_file():
            return (
                OTAWWW_FAILED_BEFORE_UPLOAD,
                f"Web UI asset not found: {path}",
            )
        try:
            www_data = path.read_bytes()
        except OSError as exc:
            return (
                OTAWWW_FAILED_BEFORE_UPLOAD,
                f"Cannot read web UI asset: {exc}",
            )
        if not www_data:
            return (
                OTAWWW_FAILED_BEFORE_UPLOAD,
                "Web UI asset is empty; refusing to upload zero bytes",
            )

        try:
            headers = await self._auth_headers(miner)
        except RuntimeError as exc:
            return (OTAWWW_FAILED_BEFORE_UPLOAD, str(exc))
        headers["Content-Type"] = "application/octet-stream"

        url = f"http://{miner.ip}{OTAWWW_ENDPOINT}"
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(timeout)) as client:
                resp = await client.post(url, content=www_data, headers=headers)
        except (httpx.ReadError, httpx.ReadTimeout):
            # Bytes were on the wire but we never saw a response. State is
            # genuinely unknown — never report this as success.
            return (
                OTAWWW_UNKNOWN_AFTER_UPLOAD,
                "Web UI OTA state unknown after connection loss/timeout; "
                "served version not verified",
            )
        except (
            httpx.WriteError,
            httpx.WriteTimeout,
            httpx.ConnectError,
            httpx.ConnectTimeout,
            httpx.PoolTimeout,
        ) as exc:
            return (
                OTAWWW_FAILED_BEFORE_UPLOAD,
                f"Web UI OTA failed before accepted response: {exc}",
            )
        except Exception as exc:  # pragma: no cover - defensive
            return (OTAWWW_FAILED_BEFORE_UPLOAD, f"Web UI OTA failed: {exc}")

        if resp.status_code == 200:
            return (
                OTAWWW_UPLOAD_ACCEPTED,
                f"Web UI ({len(www_data)} bytes) upload accepted - served "
                "version not yet verified",
            )
        return (
            OTAWWW_UPLOAD_REJECTED,
            f"Web UI OTA failed: HTTP {resp.status_code} - {resp.text[:200]}",
        )

    async def get_full_config(self, miner: Miner) -> dict[str, Any]:
        """Pull complete config from BitAxe for backup.

        Merges /api/system (writable config) and /api/system/info (read-only
        board metadata + live stats).  DCENT_axe-specific fields are included
        when present.

        Returns:
            Dict with all backup-worthy fields plus ``_backup_meta``.
        """
        from datetime import datetime, timezone

        config: dict[str, Any] = {}

        # Writable config
        sys_data = await http_get_json(
            f"http://{miner.ip}/api/system", timeout=5.0,
        )
        if sys_data:
            for key in BITAXE_BACKUP_FIELDS:
                if key in sys_data:
                    config[key] = sys_data[key]
            # Also grab any DCENT_axe extras from /api/system
            for key in DCENTAXE_FIELDS:
                if key in sys_data:
                    config[key] = sys_data[key]

        # Read-only info (board reference + version)
        info_data = await http_get_json(
            f"http://{miner.ip}/api/system/info", timeout=5.0,
        )
        if info_data:
            for key in BITAXE_INFO_FIELDS:
                if key in info_data:
                    config[key] = info_data[key]
            # DCENT_axe extras may live here too
            for key in DCENTAXE_FIELDS:
                if key in info_data and key not in config:
                    config[key] = info_data[key]

        # Metadata
        config["_backup_meta"] = {
            "ip": miner.ip,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "type": "bitaxe",
        }

        return config

    async def restore_config(
        self, miner: Miner, config: dict[str, Any],
    ) -> tuple[bool, list[str]]:
        """Apply a backup config dict to a BitAxe.

        Skips read-only fields. Sends all writable fields in a single POST
        to ``/api/system``.

        Returns:
            (success, list_of_applied_keys)
        """
        payload: dict[str, Any] = {}
        for key, value in config.items():
            if key in BITAXE_READONLY_FIELDS:
                continue
            payload[key] = value

        if not payload:
            return False, []

        resp = await http_post(
            f"http://{miner.ip}/api/system",
            json_data=payload,
            timeout=10.0,
            headers=await self._auth_headers(miner),
        )
        success = resp is not None and resp.status_code == 200
        return success, list(payload.keys())

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        shared_key = _resolve_shared_key(key)
        typed_value = _parse_value(value)

        if shared_key:
            resp = await http_post(
                f"http://{miner.ip}/api/config/shared",
                json_data=_nested_patch(shared_key, typed_value),
                timeout=10.0,
                headers=await self._auth_headers(miner),
            )
            return resp is not None and resp.status_code == 200

        # Only POST /api/system with keys that AxeOS is known to accept.
        # patch_system() validates against AXE_SETTINGS_KEYS for the same reason;
        # posting an arbitrary caller-supplied key could silently write garbage or
        # a sensitive field the caller never intended.
        if key not in AXE_SETTINGS_KEYS:
            return False

        resp = await http_post(
            f"http://{miner.ip}/api/system",
            json_data={key: typed_value},
            timeout=10.0,
            headers=await self._auth_headers(miner),
        )
        return resp is not None and resp.status_code == 200

    # ------------------------------------------------------------------
    # AxeOS settings / tuning / onboarding surface
    #
    # These complete the AxeOS REST coverage alongside the reads + OTA
    # already implemented above. Each returns an :class:`AxeApiResult`
    # (structured ``status`` + parsed ``data``) rather than a bare bool.
    # ------------------------------------------------------------------

    async def patch_system(
        self,
        miner: Miner,
        settings: dict[str, Any],
        *,
        timeout: float = 10.0,
    ) -> AxeApiResult:
        """Write settings via ``PATCH /api/system`` (canonical settings verb).

        ``PATCH /api/system`` is the modern AxeOS settings-write verb (newer
        firmware deprecated the ``POST`` form). Pass any subset of
        :data:`AXE_SETTINGS_KEYS` — e.g.
        ``{"frequency": 525, "coreVoltage": 1200, "autofanspeed": False,
        "fanspeed": 80}``. Values keep their native JSON types (AxeOS expects
        ``int``/``bool``/``str``, not stringified numbers).

        Unknown keys are refused locally with :data:`AXE_BAD_REQUEST` so a
        typo never silently writes nothing. The settings change does not take
        effect until the device reboots — call :meth:`reboot` afterwards.
        """
        if not settings:
            return AxeApiResult(
                AXE_BAD_REQUEST,
                "no settings supplied; refusing an empty PATCH",
                endpoint=SYSTEM_ENDPOINT,
            )
        unknown = sorted(k for k in settings if k not in AXE_SETTINGS_KEYS)
        if unknown:
            return AxeApiResult(
                AXE_BAD_REQUEST,
                f"unknown AxeOS setting key(s): {', '.join(unknown)}",
                endpoint=SYSTEM_ENDPOINT,
            )

        try:
            headers = await self._auth_headers(miner)
        except RuntimeError as exc:
            return AxeApiResult(
                AXE_AUTH_REQUIRED, str(exc), endpoint=SYSTEM_ENDPOINT,
            )
        headers["Content-Type"] = "application/json"

        url = f"http://{miner.ip}{SYSTEM_ENDPOINT}"
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(timeout)) as client:
                resp = await client.patch(url, json=settings, headers=headers)
        except (httpx.HTTPError, OSError) as exc:
            return AxeApiResult(
                AXE_UNREACHABLE,
                f"PATCH /api/system failed before a response: {exc}",
                endpoint=SYSTEM_ENDPOINT,
            )

        if resp.status_code in (200, 204):
            return AxeApiResult(
                AXE_OK,
                f"applied {len(settings)} setting(s) "
                "(reboot required to take effect)",
                endpoint=SYSTEM_ENDPOINT,
                http_status=resp.status_code,
            )
        return AxeApiResult(
            AXE_REJECTED,
            f"PATCH /api/system rejected: HTTP {resp.status_code} "
            f"- {resp.text[:200]}",
            endpoint=SYSTEM_ENDPOINT,
            http_status=resp.status_code,
        )

    async def get_asic_options(
        self, miner: Miner, *, timeout: float = 5.0,
    ) -> AxeApiResult:
        """Read tuning bounds via ``GET /api/system/asic``.

        Returns the ASIC option lists AxeOS exposes for the detected chip —
        frequency/voltage option arrays, default values, and the ASIC model
        string. Used to bound a tuning UI to values the firmware will accept.
        """
        return await self._get_json_result(
            miner, ASIC_ENDPOINT, "ASIC options", timeout=timeout,
        )

    async def get_statistics(
        self, miner: Miner, *, timeout: float = 5.0,
    ) -> AxeApiResult:
        """Read chart series via ``GET /api/system/statistics``.

        Returns the time-series arrays AxeOS keeps for the dashboard charts
        (hashrate / temperature / power history, plus the column ``labels``).
        """
        return await self._get_json_result(
            miner, STATISTICS_ENDPOINT, "statistics", timeout=timeout,
        )

    async def identify(
        self, miner: Miner, *, timeout: float = 5.0,
    ) -> AxeApiResult:
        """Locate the device (blink its display) via ``/api/system/identify``.

        AxeOS triggers the locate/identify blink with a ``POST`` to
        ``/api/system/identify`` (older firmware used ``GET``). We POST first
        and fall back to GET on a 404/405 so both firmware ages work.
        """
        try:
            headers = await self._auth_headers(miner)
        except RuntimeError as exc:
            return AxeApiResult(
                AXE_AUTH_REQUIRED, str(exc), endpoint=IDENTIFY_ENDPOINT,
            )

        url = f"http://{miner.ip}{IDENTIFY_ENDPOINT}"
        resp = await http_post(url, timeout=timeout, headers=headers)
        if resp is not None and resp.status_code in (404, 405):
            # Older firmware: GET-style identify.
            resp = await http_get(url, timeout=timeout, headers=headers)

        if resp is None:
            return AxeApiResult(
                AXE_UNREACHABLE,
                "identify request got no response",
                endpoint=IDENTIFY_ENDPOINT,
            )
        if resp.status_code in (200, 204):
            return AxeApiResult(
                AXE_OK,
                "identify blink triggered",
                endpoint=IDENTIFY_ENDPOINT,
                http_status=resp.status_code,
            )
        return AxeApiResult(
            AXE_REJECTED,
            f"identify rejected: HTTP {resp.status_code}",
            endpoint=IDENTIFY_ENDPOINT,
            http_status=resp.status_code,
        )

    async def wifi_scan(
        self, miner: Miner, *, timeout: float = 15.0,
    ) -> AxeApiResult:
        """List nearby networks via ``GET /wifi/scan`` (onboarding).

        Returns the access-point list AxeOS surfaces during Wi-Fi onboarding
        (SSID + RSSI + auth mode per entry). The scan can take several seconds
        on-device, hence the longer default timeout.
        """
        return await self._get_json_result(
            miner, WIFI_SCAN_ENDPOINT, "wifi scan", timeout=timeout,
        )

    async def _get_json_result(
        self,
        miner: Miner,
        endpoint: str,
        label: str,
        *,
        timeout: float,
    ) -> AxeApiResult:
        """Shared GET helper returning a structured :class:`AxeApiResult`.

        Reads use the auth headers when a password is set, parse JSON on a
        200, and map a no-response / non-200 to a distinct status so callers
        never confuse "device unreachable" with "device said no".
        """
        try:
            headers = await self._auth_headers(miner)
        except RuntimeError as exc:
            return AxeApiResult(AXE_AUTH_REQUIRED, str(exc), endpoint=endpoint)

        url = f"http://{miner.ip}{endpoint}"
        resp = await http_get(url, timeout=timeout, headers=headers)
        if resp is None:
            return AxeApiResult(
                AXE_UNREACHABLE,
                f"{label} request got no response",
                endpoint=endpoint,
            )
        if resp.status_code != 200:
            return AxeApiResult(
                AXE_REJECTED,
                f"{label} request rejected: HTTP {resp.status_code}",
                endpoint=endpoint,
                http_status=resp.status_code,
            )
        try:
            body = resp.json()
        except Exception:
            return AxeApiResult(
                AXE_REJECTED,
                f"{label} response was not valid JSON",
                endpoint=endpoint,
                http_status=resp.status_code,
            )
        return AxeApiResult(
            AXE_OK,
            f"{label} retrieved",
            endpoint=endpoint,
            http_status=resp.status_code,
            data=body,
        )


# ---------------------------------------------------------------------------
# config.cvs / NVS manufacturing-data generator + validator
#
# These are local-only, device_contact:none helpers. They produce / check the
# CSV that ESP-IDF's nvs_partition_gen.py turns into a flashable NVS .bin for a
# clean esptool factory flash. They never contact a miner.
# ---------------------------------------------------------------------------


def _nvs_value_in_range(encoding: str, value: str) -> tuple[bool, str]:
    """Validate that an integer-encoded NVS value parses and fits its range."""
    rng = _NVS_INT_RANGES.get(encoding)
    if rng is None:
        return True, ""
    try:
        parsed = int(str(value).strip(), 0)
    except (TypeError, ValueError):
        return False, f"value {value!r} is not a valid integer for {encoding}"
    low, high = rng
    if not (low <= parsed <= high):
        return False, f"value {parsed} out of range for {encoding} [{low}, {high}]"
    return True, ""


def generate_config_cvs(
    entries: dict[str, Any] | list[tuple[str, str, Any]],
    *,
    namespace: str = CONFIG_CVS_NAMESPACE,
    encodings: dict[str, str] | None = None,
    default_encoding: str = "string",
) -> str:
    """Generate an ESP-IDF NVS-partition CSV (``config.cvs``) for AxeOS.

    The output is the ``key,type,encoding,value`` CSV that
    ``nvs_partition_gen.py`` (bundled with ``esptool<=4.9.0``) consumes to
    build a flashable NVS ``.bin`` for a clean factory flash.

    Args:
        entries: Either a ``{key: value}`` mapping (encodings resolved from
            ``encodings`` or ``default_encoding``) or an explicit list of
            ``(key, encoding, value)`` 3-tuples for full control.
        namespace: NVS namespace the keys live under (AxeOS uses ``main``).
        encodings: Optional per-key encoding override when ``entries`` is a
            mapping (e.g. ``{"asicfreq": "u16"}``).
        default_encoding: Encoding for mapping keys without an explicit one.

    Returns:
        The CSV text (newline-terminated rows). It always leads with the
        header row and the namespace declaration, then one row per key.

    Raises:
        ValueError: if a key is empty / too long, or an encoding is unknown.
            (Generation is strict so we never emit a CSV esptool will reject.)
    """
    encodings = encodings or {}

    if isinstance(entries, dict):
        rows = [
            (key, encodings.get(key, default_encoding), value)
            for key, value in entries.items()
        ]
    else:
        rows = [(k, enc, val) for (k, enc, val) in entries]

    ns = str(namespace).strip()
    if not ns:
        raise ValueError("namespace must not be empty")
    if len(ns) > _NVS_MAX_KEY_LEN:
        raise ValueError(
            f"namespace {ns!r} exceeds NVS {_NVS_MAX_KEY_LEN}-char limit"
        )

    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(CONFIG_CVS_HEADER)
    writer.writerow([ns, "namespace", "", ""])

    seen: set[str] = set()
    for key, encoding, value in rows:
        key = str(key).strip()
        encoding = str(encoding).strip()
        if not key:
            raise ValueError("NVS key must not be empty")
        if len(key) > _NVS_MAX_KEY_LEN:
            raise ValueError(
                f"NVS key {key!r} exceeds {_NVS_MAX_KEY_LEN}-char limit"
            )
        if key in seen:
            raise ValueError(f"duplicate NVS key {key!r}")
        if encoding not in _NVS_DATA_ENCODINGS:
            raise ValueError(
                f"unknown NVS encoding {encoding!r} for key {key!r} "
                f"(expected one of {sorted(_NVS_DATA_ENCODINGS)})"
            )
        ok, why = _nvs_value_in_range(encoding, str(value))
        if not ok:
            raise ValueError(f"key {key!r}: {why}")
        seen.add(key)
        writer.writerow([key, "data", encoding, str(value)])

    return out.getvalue()


def validate_config_cvs(source: str | Path) -> ConfigCvsValidation:
    """Validate a config.cvs (NVS CSV) before a factory ``esptool`` flash.

    Accepts either a path to a ``.cvs``/``.csv`` file or the CSV text itself.
    Checks the ESP-IDF NVS-CSV contract that AxeOS factory data depends on:

    * exact header ``key,type,encoding,value``;
    * the first data row is a ``namespace`` declaration (non-empty name);
    * every subsequent row is a ``data`` row with a known encoding;
    * keys are non-empty, unique, and within the 15-char NVS limit;
    * integer-encoded values parse and fit their declared range;
    * at least one data key exists (an empty namespace is not useful).

    Returns a :class:`ConfigCvsValidation`. Never raises on malformed input —
    a bad CSV comes back ``valid=False`` with a human-readable ``message`` so
    callers can fail closed before flashing.
    """
    try:
        if isinstance(source, Path) or (
            isinstance(source, str)
            and "\n" not in source
            and Path(source).suffix.lower() in (".cvs", ".csv")
            and Path(source).exists()
        ):
            path = Path(source)
            if not path.is_file():
                return ConfigCvsValidation(False, f"config.cvs not found: {path}")
            text = path.read_text(encoding="utf-8")
        else:
            text = str(source)
    except OSError as exc:
        return ConfigCvsValidation(False, f"cannot read config.cvs: {exc}")

    # Drop blank lines and full-line comments (ESP-IDF allows '#' comments).
    raw_lines = [
        ln for ln in text.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    if not raw_lines:
        return ConfigCvsValidation(False, "config.cvs is empty")

    reader = csv.reader(io.StringIO("\n".join(raw_lines)))
    records = [row for row in reader if row]
    if not records:
        return ConfigCvsValidation(False, "config.cvs has no parseable rows")

    header = [c.strip() for c in records[0][: len(CONFIG_CVS_HEADER)]]
    if tuple(header) != CONFIG_CVS_HEADER:
        return ConfigCvsValidation(
            False,
            f"header must be {','.join(CONFIG_CVS_HEADER)}; got {','.join(records[0])!r}",
        )

    body = records[1:]
    if not body:
        return ConfigCvsValidation(False, "config.cvs has a header but no rows")

    first = [c.strip() for c in body[0]]
    if len(first) < 2 or first[1] != "namespace":
        return ConfigCvsValidation(
            False,
            "first data row must declare a namespace (type column == 'namespace')",
        )
    namespace = first[0]
    if not namespace:
        return ConfigCvsValidation(False, "namespace name must not be empty")
    if len(namespace) > _NVS_MAX_KEY_LEN:
        return ConfigCvsValidation(
            False,
            f"namespace {namespace!r} exceeds {_NVS_MAX_KEY_LEN}-char limit",
        )

    keys: list[str] = []
    seen: set[str] = set()
    for row in body[1:]:
        cells = [c.strip() for c in row]
        if len(cells) < 3:
            return ConfigCvsValidation(
                False, f"data row has too few columns: {row!r}"
            )
        key, etype, encoding = cells[0], cells[1], cells[2]
        value = cells[3] if len(cells) > 3 else ""
        if etype == "namespace":
            return ConfigCvsValidation(
                False,
                f"only one namespace allowed; second namespace at key {key!r}",
            )
        if etype not in ("data", "file"):
            return ConfigCvsValidation(
                False, f"key {key!r}: type must be 'data' or 'file', got {etype!r}"
            )
        if not key:
            return ConfigCvsValidation(False, "NVS key must not be empty")
        if len(key) > _NVS_MAX_KEY_LEN:
            return ConfigCvsValidation(
                False, f"NVS key {key!r} exceeds {_NVS_MAX_KEY_LEN}-char limit"
            )
        if key in seen:
            return ConfigCvsValidation(False, f"duplicate NVS key {key!r}")
        valid_encodings = (
            _NVS_FILE_ENCODINGS if etype == "file" else _NVS_DATA_ENCODINGS
        )
        if encoding not in valid_encodings:
            return ConfigCvsValidation(
                False,
                f"key {key!r}: unknown {etype} encoding {encoding!r}",
            )
        if etype == "data":
            ok, why = _nvs_value_in_range(encoding, value)
            if not ok:
                return ConfigCvsValidation(False, f"key {key!r}: {why}")
        seen.add(key)
        keys.append(key)

    if not keys:
        return ConfigCvsValidation(
            False,
            "config.cvs declares a namespace but no data keys",
            namespace=namespace,
        )

    return ConfigCvsValidation(
        True,
        f"valid config.cvs: namespace {namespace!r}, {len(keys)} key(s) "
        f"(flash with {ESPTOOL_NVS_PIN})",
        namespace=namespace,
        key_count=len(keys),
        keys=tuple(keys),
    )
