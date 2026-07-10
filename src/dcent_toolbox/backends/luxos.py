# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""LuxOS backend - HTTP luxminer API + guarded SSH config writes."""

from __future__ import annotations

import json
import re
import shlex
import tempfile
from pathlib import Path
from urllib.parse import quote

from dcent_toolbox.backends import register_backend
from dcent_toolbox.backends._cgminer_shape import (
    apply_summary,
    blocks as _blocks,
    first_block as _first_block,
)
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.core.miner import (
    FirmwareType,
    Miner,
    MinerMake,
    MinerStatus,
    PoolConfig,
)
from dcent_toolbox.transport.http import http_get_json, http_post
from dcent_toolbox.transport.ssh import ssh_command, ssh_upload

LUXOS_GROUPS_CONFIG_PATH = "/config/luxminer.conf.d/groups.toml"
REMOTE_LUXOS_GROUPS_STAGING = "/tmp/dcent-luxos-groups.toml"
_TOML_KEY_RE = re.compile(r"^(\s*)([A-Za-z0-9_-]+)(\s*=\s*)(.*?)(\s*)$")


def _toml_string(value: str) -> str:
    return json.dumps(value)


def _strip_toml_comment(value: str) -> str:
    in_quote = ""
    escaped = False
    for idx, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if char == "\\" and in_quote == '"':
            escaped = True
            continue
        if char in {'"', "'"}:
            if in_quote == char:
                in_quote = ""
            elif not in_quote:
                in_quote = char
            continue
        if char == "#" and not in_quote:
            return value[:idx].rstrip()
    return value.strip()


def _parse_toml_scalar(raw: str) -> str:
    raw = _strip_toml_comment(raw).rstrip(",")
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {'"', "'"}:
        if raw[0] == '"':
            try:
                return str(json.loads(raw))
            except Exception:
                pass
        return raw[1:-1]
    return raw


def _find_table_ranges(lines: list[str], header: str) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for idx, line in enumerate(lines):
        if line.strip() != header:
            continue
        end = idx + 1
        while end < len(lines):
            stripped = lines[end].strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                break
            end += 1
        ranges.append((idx, end))
    return ranges


def _find_first_group_insert_at(lines: list[str]) -> int | None:
    for idx, line in enumerate(lines):
        if line.strip() != "[[group]]":
            continue
        end = idx + 1
        while end < len(lines):
            stripped = lines[end].strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                return end
            end += 1
        return end
    return None


def _pool_lines(pools: list[PoolConfig]) -> list[str] | None:
    lines: list[str] = []
    for pool in pools[:3]:
        if not pool.url:
            continue
        lines.extend([
            "[[group.pool]]",
            f"url = {_toml_string(pool.url)}",
            f"user = {_toml_string(pool.worker)}",
            f"password = {_toml_string(pool.password)}",
            "",
        ])
    if not lines:
        return None
    return lines[:-1]


def _read_luxos_pool_config(config_text: str) -> list[PoolConfig]:
    lines = config_text.splitlines()
    pools: list[PoolConfig] = []
    for start, end in _find_table_ranges(lines, "[[group.pool]]"):
        fields: dict[str, str] = {}
        for line in lines[start + 1:end]:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = _TOML_KEY_RE.match(line)
            if not match:
                continue
            key = match.group(2)
            if key in {"enabled", "url", "user", "password"}:
                fields[key] = _parse_toml_scalar(match.group(4))
        if fields.get("enabled", "true").lower() == "false":
            continue
        if not fields.get("url"):
            continue
        pools.append(PoolConfig(
            url=fields["url"],
            worker=fields.get("user", ""),
            password=fields.get("password", "x"),
        ))
    return pools


def _apply_luxos_pool_config(config_text: str, pools: list[PoolConfig]) -> str | None:
    new_pool_lines = _pool_lines(pools)
    if new_pool_lines is None:
        return None

    lines = config_text.splitlines()
    had_trailing_newline = config_text.endswith("\n")
    ranges = _find_table_ranges(lines, "[[group.pool]]")

    if ranges:
        insert_at = ranges[0][0]
        for start, end in reversed(ranges):
            del lines[start:end]
        if insert_at > 0 and lines[insert_at - 1].strip():
            # Blank is prepended into new_pool_lines itself; don't advance insert_at
            # or lines following the insertion point will end up before the blank.
            new_pool_lines = [""] + new_pool_lines
        lines[insert_at:insert_at] = new_pool_lines
    else:
        insert_at = _find_first_group_insert_at(lines)
        if insert_at is None:
            if lines and lines[-1].strip():
                lines.append("")
            lines.extend(["[[group]]", 'name = "default"', "", *new_pool_lines])
        else:
            if insert_at > 0 and lines[insert_at - 1].strip():
                # Same: blank goes into new_pool_lines, insertion point stays put.
                new_pool_lines = [""] + new_pool_lines
            lines[insert_at:insert_at] = new_pool_lines

    return "\n".join(lines) + ("\n" if had_trailing_newline else "")


def _split_luxos_config_output(output: str | None) -> str | None:
    if not output:
        return None
    marker = "DCENT_LUXOS_GROUPS_BEGIN\n"
    if marker not in output:
        return None
    body = output.split(marker, 1)[1]
    return body if body.strip() else None


# _blocks / _first_block are the shared CGMiner section-extractors, imported
# above from backends._cgminer_shape (they used to be duplicated here).


def _float_value(value, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _int_value(value, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _format_luxos_log_live(payload: dict | None) -> str | None:
    if not payload:
        return None
    entries = payload.get("entries")
    if not isinstance(entries, list):
        return None

    lines: list[str] = []
    for entry in entries:
        if isinstance(entry, str):
            text = entry.strip()
            if text:
                lines.append(text)
            continue
        if not isinstance(entry, dict):
            continue
        content = entry.get("content") or entry.get("message") or entry.get("line")
        if not content:
            continue
        prefix = " ".join(
            str(part)
            for part in (entry.get("timestamp"), entry.get("level"))
            if part
        )
        line = f"{prefix} {content}" if prefix else str(content)
        lines.append(line.strip())

    return "\n".join(lines) if lines else None


@register_backend(
    FirmwareType.LUXOS,
    backend_id="luxos",
    transports=("http-luxminer", "cgminer-rpc", "ssh"),
    capabilities=(
        "detect",
        "inventory",
        "monitoring",
        "pools-read",
        "pools-rw",
        "config-read",
        "logs-read",
        "reboot",
    ),
)
class LuxOSBackend:
    """Backend for LuxOS firmware.

    LuxOS exposes public read-only luxminer commands on HTTP port 8080 and
    stores pool groups in `/config/luxminer.conf.d/groups.toml`.
    """

    async def _api_command(
        self,
        miner: Miner,
        command: str,
        parameter: str | None = None,
        timeout: float = 5.0,
    ) -> dict | None:
        payload = {"command": command}
        if parameter:
            payload["parameter"] = parameter

        cred = miner.credentials
        username = cred[0] if cred else None
        password = cred[1] if cred else None
        resp = await http_post(
            f"http://{miner.ip}:8080/api?command={quote(command)}",
            json_data=payload,
            username=username,
            password=password,
            timeout=timeout,
            headers={"Content-Type": "application/json"},
        )
        if not resp or resp.status_code != 200:
            return None
        try:
            data = resp.json()
        except Exception:
            return None
        return data if isinstance(data, dict) else None

    async def get_info(self, miner: Miner) -> Miner:
        miner.make = MinerMake.BITMAIN
        version = await self._api_command(miner, "version")
        block = _first_block(version, "VERSION", "version")
        if block:
            miner.model = block.get("Type", miner.model)
            miner.firmware_version = (
                block.get("LUXminer")
                or block.get("Miner")
                or miner.firmware_version
            )

        if miner.has_ssh:
            cred = miner.credentials or ("root", "root")
            output = await ssh_command(
                miner.ip,
                cred[0],
                cred[1],
                "hostname 2>/dev/null; cat /firmware/version.txt 2>/dev/null",
                timeout=5.0,
            )
            if output:
                lines = [line.strip() for line in output.splitlines() if line.strip()]
                if lines:
                    miner.hostname = lines[0]
                if len(lines) > 1 and not miner.firmware_version:
                    miner.firmware_version = lines[1]
        return miner

    async def get_status(self, miner: Miner) -> MinerStatus:
        status = MinerStatus()

        summary = _first_block(await self._api_command(miner, "summary"), "SUMMARY", "summary")
        # SUMMARY hashrate/shares/hw-errors/uptime via the shared wire contract.
        apply_summary(status, summary)

        fans = _blocks(await self._api_command(miner, "fans"), "FAN", "fans")
        for fan in fans:
            rpm = _int_value(fan.get("RPM"))
            if rpm > 0:
                status.fan_speeds.append(rpm)

        devs = _blocks(await self._api_command(miner, "devs"), "DEVS", "devs")
        boards = []
        for dev in devs:
            board = {
                "id": dev.get("ASC", dev.get("ID", 0)),
                "hashrate_ghs": _float_value(dev.get("MHS 5s")) / 1000,
                "temp": _float_value(dev.get("Temperature", dev.get("Temp", 0))),
                "status": dev.get("Status", ""),
                "board": dev.get("Board", ""),
                "serial": dev.get("SerialNumber", ""),
            }
            boards.append(board)
            if board["temp"] > 0:
                status.temps.append(board["temp"])
        miner.boards = boards

        return status

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        data = await self._api_command(miner, "pools")
        pools = [
            PoolConfig(
                url=pool.get("URL", ""),
                worker=pool.get("User", ""),
                password=pool.get("Pass", pool.get("Password", "")),
            )
            for pool in _blocks(data, "POOLS", "pools")
            if pool.get("URL")
        ]
        if pools:
            return pools

        config = await self._read_groups_config(miner)
        return _read_luxos_pool_config(config) if config else []

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        if not pools:
            return False
        config = await self._read_groups_config(miner)
        if config is None:
            return False
        updated = _apply_luxos_pool_config(config, pools)
        if updated is None:
            return False
        return await self._write_groups_config(miner, updated)

    async def reboot(self, miner: Miner) -> bool:
        for user, pwd in self._candidate_credentials(miner):
            result = await ssh_command(miner.ip, user, pwd, "reboot", timeout=5.0)
            if result is not None:
                miner.credentials = (user, pwd)
                return True
        return False

    async def get_logs(self, miner: Miner) -> str:
        cred = miner.credentials
        payload = await http_get_json(
            f"http://{miner.ip}:8080/log/live?page=0&page_size=100&sort=desc",
            username=cred[0] if cred else None,
            password=cred[1] if cred else None,
            timeout=5.0,
        )
        logs = _format_luxos_log_live(payload)
        if logs:
            return logs

        for user, pwd in self._candidate_credentials(miner):
            result = await ssh_command(
                miner.ip,
                user,
                pwd,
                "tail -100 /logs/luxminer.log 2>/dev/null || "
                "tail -100 /persistent/miner/current/luxminer.log 2>/dev/null || "
                "tail -100 /var/log/messages 2>/dev/null",
                timeout=10.0,
            )
            if result is not None:
                miner.credentials = (user, pwd)
                return result
        return ""

    async def get_config(self, miner: Miner, key: str) -> str | None:
        if key not in {"groups", "pools"}:
            return None
        config = await self._read_groups_config(miner)
        return config

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        return False

    async def _read_groups_config(self, miner: Miner) -> str | None:
        read_cmd = (
            f"test -f {shlex.quote(LUXOS_GROUPS_CONFIG_PATH)} && "
            "echo DCENT_LUXOS_GROUPS_BEGIN && "
            f"cat {shlex.quote(LUXOS_GROUPS_CONFIG_PATH)}"
        )
        for user, pwd in self._candidate_credentials(miner):
            output = await ssh_command(miner.ip, user, pwd, read_cmd, timeout=10.0)
            config = _split_luxos_config_output(output)
            if config is not None:
                miner.credentials = (user, pwd)
                return config
        return None

    async def _write_groups_config(self, miner: Miner, config_text: str) -> bool:
        if not miner.credentials:
            return False
        user, pwd = miner.credentials
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                newline="\n",
                prefix="dcent-luxos-groups-",
                suffix=".toml",
                delete=False,
            ) as tmp:
                tmp.write(config_text)
                tmp_path = Path(tmp.name)

            if not await ssh_upload(
                miner.ip,
                user,
                pwd,
                tmp_path,
                REMOTE_LUXOS_GROUPS_STAGING,
                timeout=30.0,
            ):
                return False

            cmd = (
                "set -eu; "
                f"cfg={shlex.quote(LUXOS_GROUPS_CONFIG_PATH)}; "
                f"staged={shlex.quote(REMOTE_LUXOS_GROUPS_STAGING)}; "
                "mkdir -p \"$(dirname \"$cfg\")\"; "
                "test -s \"$staged\"; "
                "if [ -f \"$cfg\" ]; then cp \"$cfg\" \"${cfg}.dcent-bak-$(date +%s)\"; fi; "
                "cp \"$staged\" \"$cfg\"; "
                "chmod 0644 \"$cfg\"; "
                "sync; "
                "rm -f \"$staged\"; "
                "(/etc/init.d/luxminer-init restart || killall -HUP luxminer 2>/dev/null || true); "
                "echo DCENT_LUXOS_GROUPS_UPDATED"
            )
            output = await ssh_command(miner.ip, user, pwd, cmd, timeout=30.0)
            return bool(output and "DCENT_LUXOS_GROUPS_UPDATED" in output)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    def _candidate_credentials(self, miner: Miner) -> list[tuple[str, str]]:
        creds: list[tuple[str, str]] = []
        if miner.credentials:
            creds.append(miner.credentials)
        for cred in get_credentials(FirmwareType.LUXOS):
            if cred not in creds:
                creds.append(cred)
        return creds
