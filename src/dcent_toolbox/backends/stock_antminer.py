# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Stock Antminer backend — CGMiner RPC + HTTP digest auth."""

from __future__ import annotations

import json
import shlex
import tempfile
from pathlib import Path

from dcent_toolbox.backends import register_backend
from dcent_toolbox.backends._cgminer_shape import (
    apply_summary, boards_from_devs, first_block,
)
from dcent_toolbox.core.miner import (
    FirmwareType, Miner, MinerMake, MinerStatus, PoolConfig,
)
from dcent_toolbox.transport.cgminer_api import (
    get_summary, get_pools as api_get_pools, get_devs, get_version,
)
from dcent_toolbox.transport.http import http_get, http_get_json
from dcent_toolbox.transport.ssh import ssh_command, ssh_upload
from dcent_toolbox.core.credentials import get_credentials

STOCK_CONFIG_PATHS = ("/config/bmminer.conf", "/config/cgminer.conf")
REMOTE_POOL_CONFIG_STAGING = "/tmp/dcent_pool_config.json"


def _stock_pool_entries(pools: list[PoolConfig]) -> list[dict[str, str]]:
    """Return Bitmain bmminer/cgminer JSON pool entries."""
    return [
        {"url": pool.url, "user": pool.worker, "pass": pool.password}
        for pool in pools[:3]
    ]


def _apply_stock_pool_config(config_text: str, pools: list[PoolConfig]) -> str | None:
    """Update only the pools array in a stock Bitmain miner config."""
    if not pools:
        return None
    try:
        config = json.loads(config_text)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(config, dict):
        return None

    config["pools"] = _stock_pool_entries(pools)
    return json.dumps(config, indent=4) + "\n"


def _parse_stock_config_value(value: str):
    """Parse CLI config values into JSON-compatible values."""
    stripped = value.strip()
    lowered = stripped.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered == "null":
        return None
    try:
        return int(stripped)
    except ValueError:
        pass
    try:
        return float(stripped)
    except ValueError:
        pass
    if stripped.startswith(("{", "[", '"')):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass
    return value


def _nested_get(data: dict, key: str):
    current = data
    for part in key.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _nested_set(data: dict, key: str, value) -> bool:
    parts = [part for part in key.split(".") if part]
    if not parts:
        return False
    current = data
    for part in parts[:-1]:
        child = current.get(part)
        if not isinstance(child, dict):
            child = {}
            current[part] = child
        current = child
    current[parts[-1]] = value
    return True


def _apply_stock_config_value(config_text: str, key: str, value: str) -> str | None:
    """Update a top-level or dotted-path value in a stock Bitmain config."""
    try:
        config = json.loads(config_text)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(config, dict):
        return None
    if key == "pools" or key.startswith("pools."):
        return None

    if not _nested_set(config, key, _parse_stock_config_value(value)):
        return None
    return json.dumps(config, indent=4) + "\n"


def _split_stock_config_output(output: str | None) -> tuple[str, str] | None:
    """Split the sentinel path header from SSH-collected config content."""
    if not output:
        return None
    header, _, body = output.partition("\n")
    prefix = "DCENT_CONFIG_PATH="
    if not header.startswith(prefix):
        return None
    path = header[len(prefix):].strip()
    if path not in STOCK_CONFIG_PATHS:
        return None
    if not body.strip():
        return None
    return path, body


def _stock_restart_command(config_path: str, success_marker: str = "DCENT_CONFIG_UPDATED") -> str:
    """Build a bounded stock firmware config replacement command."""
    safe_config_path = shlex.quote(config_path)
    safe_staging_path = shlex.quote(REMOTE_POOL_CONFIG_STAGING)
    return (
        "set -eu; "
        f"cfg={safe_config_path}; "
        f"staged={safe_staging_path}; "
        'backup="${cfg}.dcent-bak-$(date +%s)"; '
        'test -s "$staged"; '
        'cp "$cfg" "$backup"; '
        'cp "$staged" "$cfg"; '
        'sync; '
        'rm -f "$staged"; '
        "(/etc/init.d/bmminer.sh restart "
        "|| /etc/init.d/cgminer.sh restart "
        "|| /etc/init.d/bmminer restart "
        "|| /etc/init.d/cgminer restart "
        "|| killall -HUP bmminer cgminer 2>/dev/null "
        "|| true); "
        f"echo {shlex.quote(success_marker)}"
    )


@register_backend(
    FirmwareType.STOCK_BITMAIN,
    backend_id="stock-antminer",
    transports=("http-cgi", "cgminer-rpc", "ssh"),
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
class StockAntminerBackend:
    """Backend for stock Bitmain firmware (CGMiner/BMMiner RPC + HTTP digest)."""

    async def get_info(self, miner: Miner) -> Miner:
        # Try HTTP system info
        cred = miner.http_credentials or miner.credentials or ("root", "root")
        data = await http_get_json(
            f"http://{miner.ip}/cgi-bin/get_system_info.cgi",
            username=cred[0], password=cred[1],
            timeout=5.0, digest_auth=True,
        )
        if data:
            miner.http_credentials = cred
            miner.model = data.get("minertype", miner.model)
            miner.firmware_version = data.get("system_filesystem_version", "")
            miner.make = MinerMake.BITMAIN
            miner.hostname = data.get("hostname", "")
            miner.mac = data.get("macaddr", "")

        # Supplement with API version
        ver = await get_version(miner.ip)
        if ver:
            v = ver.get("VERSION", [{}])
            if isinstance(v, list) and v:
                v = v[0]
                if "Type" in v:
                    miner.model = miner.model or v["Type"]

        return miner

    async def get_status(self, miner: Miner) -> MinerStatus:
        status = MinerStatus()

        # SUMMARY (hashrate/shares/hw-errors/uptime) via the shared CGMiner
        # wire contract — one place owns the GH/s-vs-MH/s unit rule.
        apply_summary(status, first_block(await get_summary(miner.ip), "SUMMARY"))

        devs = await get_devs(miner.ip)
        if devs:
            boards = boards_from_devs(devs)
            miner.boards = boards
            status.temps.extend(b["temp"] for b in boards if b["temp"] > 0)

        return status

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        data = await api_get_pools(miner.ip)
        if not data:
            return []

        pools = []
        for p in data.get("POOLS", []):
            pools.append(PoolConfig(
                url=p.get("URL", ""),
                worker=p.get("User", ""),
                password=p.get("Pass", ""),
            ))
        return pools

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        if not pools:
            return False

        split = await self._read_stock_config(miner)
        if split is None:
            return False

        config_path, config_text = split
        updated_config = _apply_stock_pool_config(config_text, pools)
        if updated_config is None:
            return False

        return await self._write_stock_config(
            miner,
            config_path,
            updated_config,
            success_marker="DCENT_POOLS_UPDATED",
            temp_prefix="dcent-stock-pools-",
        )

    async def _read_stock_config(self, miner: Miner) -> tuple[str, str] | None:
        credential = miner.ssh_credentials or miner.credentials
        if not miner.has_ssh or not credential:
            return None

        user, passwd = credential
        read_cmd = (
            "for f in /config/bmminer.conf /config/cgminer.conf; do "
            'if [ -f "$f" ]; then '
            'printf "DCENT_CONFIG_PATH=%s\\n" "$f"; '
            'cat "$f"; '
            "exit 0; "
            "fi; "
            "done; "
            "exit 1"
        )
        result = await ssh_command(miner.ip, user, passwd, read_cmd, timeout=10.0)
        return _split_stock_config_output(result)

    async def _write_stock_config(
        self,
        miner: Miner,
        config_path: str,
        config_text: str,
        success_marker: str = "DCENT_CONFIG_UPDATED",
        temp_prefix: str = "dcent-stock-config-",
    ) -> bool:
        credential = miner.ssh_credentials or miner.credentials
        if not miner.has_ssh or not credential:
            return False

        user, passwd = credential
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                prefix=temp_prefix,
                suffix=".json",
                delete=False,
            ) as handle:
                handle.write(config_text)
                temp_path = Path(handle.name)

            uploaded = await ssh_upload(
                miner.ip,
                user,
                passwd,
                temp_path,
                REMOTE_POOL_CONFIG_STAGING,
                timeout=30.0,
            )
            if not uploaded:
                return False

            output = await ssh_command(
                miner.ip,
                user,
                passwd,
                _stock_restart_command(config_path, success_marker),
                timeout=20.0,
            )
            return bool(output and success_marker in output)
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)

    async def reboot(self, miner: Miner) -> bool:
        # Try HTTP reboot first
        cred = miner.http_credentials or miner.credentials or ("root", "root")
        resp = await http_get(
            f"http://{miner.ip}/cgi-bin/reboot.cgi",
            username=cred[0], password=cred[1],
            timeout=10.0, digest_auth=True,
        )
        if resp and resp.status_code == 200:
            return True

        # SSH fallback. A2a-1: stock S9 has no `reboot` in PATH, so the old
        # literal `reboot` either errored to stderr (stdout empty -> the old
        # `result is not None` check reported a FALSE success) or, ironically, a
        # real reboot dropped the channel (-> None -> reported failure). Use the
        # stock-correct command; a working reboot drops the SSH link, so report
        # only that the command was ISSUED (`dcent reboot` frames this as
        # COMMAND_SENT, never a verified reboot).
        if miner.has_ssh:
            # An independently authenticated SSH account outranks unrelated
            # HTTP credentials, especially stock's non-root miner account.
            creds = ([miner.ssh_credentials] if miner.ssh_credentials else
                     get_credentials(miner.firmware, password=(miner.credentials or cred)[1]))
            reboot_cmd = "sync; /sbin/reboot 2>/dev/null || kill -15 1"
            for user, pwd in creds:
                await ssh_command(miner.ip, user, pwd, reboot_cmd, timeout=5.0)
                return True

        return False

    async def get_logs(self, miner: Miner) -> str:
        credential = miner.ssh_credentials or miner.credentials
        if not miner.has_ssh or not credential:
            return ""
        user, passwd = credential
        result = await ssh_command(
            miner.ip, user, passwd,
            "tail -100 /var/log/messages 2>/dev/null || dmesg | tail -100",
        )
        return result or ""

    async def get_config(self, miner: Miner, key: str) -> str | None:
        split = await self._read_stock_config(miner)
        if split is None:
            return None

        _, config_text = split
        try:
            config = json.loads(config_text)
        except (json.JSONDecodeError, ValueError):
            return None
        if not isinstance(config, dict):
            return None

        value = _nested_get(config, key)
        if value is None and "." not in key:
            value = config.get(key)
        if value is None:
            return None
        if isinstance(value, (dict, list)):
            return json.dumps(value, separators=(",", ":"))
        return str(value)

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        split = await self._read_stock_config(miner)
        if split is None:
            return False

        config_path, config_text = split
        updated_config = _apply_stock_config_value(config_text, key, value)
        if updated_config is None:
            return False
        return await self._write_stock_config(miner, config_path, updated_config)
