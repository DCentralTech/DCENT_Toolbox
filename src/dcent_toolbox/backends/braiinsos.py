# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BraiinsOS backend — gRPC on port 50051 + HTTP/Luci fallback."""

from __future__ import annotations

import json
import re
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
    get_summary, get_pools as api_get_pools, get_devs,
)
from dcent_toolbox.transport.http import http_get_json
from dcent_toolbox.transport.ssh import ssh_command, ssh_upload
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.utils.logging import log

# Optional gRPC import
try:
    import grpc
    HAS_GRPC = True
except ImportError:
    HAS_GRPC = False


REMOTE_BOSMINER_CONFIG_STAGING = "/tmp/dcent-bosminer.toml"
_TOML_KEY_RE = re.compile(r"^(\s*)([A-Za-z0-9_-]+)(\s*=\s*)(.*?)(\s*)$")


def _split_braiins_config_output(output: str) -> str | None:
    marker = "DCENT_BOSMINER_CONFIG_BEGIN\n"
    if marker not in output:
        return None
    return output.split(marker, 1)[1]


def _format_braiins_toml_value(value: str) -> str | None:
    value = value.strip()
    if not value or "\n" in value or "\r" in value:
        return None

    lower = value.lower()
    if lower in {"true", "false"}:
        return lower

    if re.fullmatch(r"[-+]?(0|[1-9][0-9]*)", value):
        return value

    if re.fullmatch(r"[-+]?(0|[1-9][0-9]*)\.[0-9]+", value):
        return value

    if value.startswith(('"', "'")) and value.endswith(value[0]):
        return value

    if (value.startswith("[") and value.endswith("]")) or (
        value.startswith("{") and value.endswith("}")
    ):
        return value

    return json.dumps(value)


def _strip_braiins_toml_comment(value: str) -> str:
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


def _parse_braiins_toml_scalar(raw: str) -> str:
    raw = _strip_braiins_toml_comment(raw).rstrip(",")
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {'"', "'"}:
        if raw[0] == '"':
            try:
                decoded = json.loads(raw)
                return str(decoded)
            except Exception:
                pass
        return raw[1:-1]
    return raw


def _split_braiins_toml_key(key: str) -> tuple[str | None, str] | None:
    parts = [part.strip() for part in key.split(".") if part.strip()]
    if not parts:
        return None
    if any(not re.fullmatch(r"[A-Za-z0-9_-]+", part) for part in parts):
        return None
    if len(parts) == 1:
        return None, parts[0]
    return ".".join(parts[:-1]), parts[-1]


def _find_section_bounds(lines: list[str], section: str) -> tuple[int, int] | None:
    start = None
    header = f"[{section}]"
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped == header:
            start = idx
            continue
        if start is not None and stripped.startswith("[") and stripped.endswith("]"):
            return start, idx
    if start is None:
        return None
    return start, len(lines)


def _apply_braiins_toml_value(config_text: str, key: str, value: str) -> str | None:
    split_key = _split_braiins_toml_key(key)
    formatted = _format_braiins_toml_value(value)
    if split_key is None or formatted is None:
        return None

    section, leaf_key = split_key
    lines = config_text.splitlines()
    had_trailing_newline = config_text.endswith("\n")

    search_start = 0
    search_end = len(lines)
    if section:
        bounds = _find_section_bounds(lines, section)
        if bounds is None:
            if lines and lines[-1].strip():
                lines.append("")
            lines.extend([f"[{section}]", f"{leaf_key} = {formatted}"])
            return "\n".join(lines) + "\n"
        search_start, search_end = bounds[0] + 1, bounds[1]

    insert_at = search_end
    for idx in range(search_start, search_end):
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _TOML_KEY_RE.match(line)
        if match and match.group(2) == leaf_key:
            lines[idx] = f"{match.group(1)}{leaf_key}{match.group(3)}{formatted}"
            suffix = _preserve_inline_toml_comment(match.group(4))
            if suffix:
                lines[idx] += f" {suffix}"
            return "\n".join(lines) + ("\n" if had_trailing_newline else "")

    lines.insert(insert_at, f"{leaf_key} = {formatted}")
    return "\n".join(lines) + ("\n" if had_trailing_newline else "")


def _preserve_inline_toml_comment(raw_value: str) -> str:
    in_quote = ""
    escaped = False
    for idx, char in enumerate(raw_value):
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
            return raw_value[idx:].strip()
    return ""


def _read_braiins_toml_value(config_text: str, key: str) -> str | None:
    split_key = _split_braiins_toml_key(key)
    if split_key is None:
        return None
    section, leaf_key = split_key
    lines = config_text.splitlines()

    search_start = 0
    search_end = len(lines)
    if section:
        bounds = _find_section_bounds(lines, section)
        if bounds is None:
            return None
        search_start, search_end = bounds[0] + 1, bounds[1]

    for line in lines[search_start:search_end]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _TOML_KEY_RE.match(line)
        if match and match.group(2) == leaf_key:
            return _parse_braiins_toml_scalar(match.group(4))
    return None


def _format_braiins_toml_string(value: str) -> str:
    return json.dumps(value)


def _braiins_pool_lines(pools: list[PoolConfig]) -> list[str] | None:
    lines: list[str] = []
    for pool in pools[:3]:
        if not pool.url:
            continue
        lines.extend([
            "[[group.pool]]",
            "enabled = true",
            f"url = {_format_braiins_toml_string(pool.url)}",
            f"user = {_format_braiins_toml_string(pool.worker)}",
            f"password = {_format_braiins_toml_string(pool.password)}",
            "",
        ])
    if not lines:
        return None
    return lines[:-1]


def _find_braiins_table_ranges(lines: list[str], header: str) -> list[tuple[int, int]]:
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


def _find_braiins_first_group_insert_at(lines: list[str]) -> int | None:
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


def _read_braiins_pool_config(config_text: str) -> list[PoolConfig]:
    lines = config_text.splitlines()
    pools: list[PoolConfig] = []
    for start, end in _find_braiins_table_ranges(lines, "[[group.pool]]"):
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
                fields[key] = _parse_braiins_toml_scalar(match.group(4))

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


def _apply_braiins_pool_config(config_text: str, pools: list[PoolConfig]) -> str | None:
    pool_lines = _braiins_pool_lines(pools)
    if pool_lines is None:
        return None

    lines = config_text.splitlines()
    had_trailing_newline = config_text.endswith("\n")
    ranges = _find_braiins_table_ranges(lines, "[[group.pool]]")

    if ranges:
        insert_at = ranges[0][0]
        for start, end in reversed(ranges):
            del lines[start:end]
        if insert_at > 0 and lines[insert_at - 1].strip():
            # Blank is prepended into pool_lines itself; don't advance insert_at.
            pool_lines = [""] + pool_lines
        lines[insert_at:insert_at] = pool_lines
    else:
        insert_at = _find_braiins_first_group_insert_at(lines)
        if insert_at is None:
            if lines and lines[-1].strip():
                lines.append("")
            lines.extend(["[[group]]", "name = \"Default\"", "", *pool_lines])
        else:
            if insert_at > 0 and lines[insert_at - 1].strip():
                # Blank is prepended into pool_lines itself; don't advance insert_at.
                pool_lines = [""] + pool_lines
            lines[insert_at:insert_at] = pool_lines

    return "\n".join(lines) + ("\n" if had_trailing_newline else "")


@register_backend(
    FirmwareType.BRAIINSOS,
    backend_id="braiinsos",
    transports=("http-luci", "cgminer-rpc", "ssh"),
    capabilities=("detect", "inventory", "monitoring", "pools-read", "pools-rw", "config-read", "config-rw", "reboot"),
)
class BraiinsOSBackend:
    """Backend for BraiinsOS firmware.

    Supports gRPC (port 50051) when grpcio is installed,
    falls back to CGMiner API (port 4028) + SSH.
    """

    async def get_info(self, miner: Miner) -> Miner:
        miner.make = MinerMake.BITMAIN

        # Try SSH version detection
        cred = miner.credentials or ("root", "")
        output = await ssh_command(
            miner.ip, cred[0], cred[1],
            'cat /etc/bos_version 2>/dev/null; cat /etc/bos_mode 2>/dev/null',
            timeout=5.0,
        )
        if output:
            lines = output.strip().split("\n")
            if lines:
                miner.firmware_version = lines[0].strip()

        # Try Luci API for model
        data = await http_get_json(
            f"http://{miner.ip}/cgi-bin/luci/admin/status/cgminer/data",
            timeout=5.0,
        )
        if data:
            miner.model = data.get("Type", miner.model)

        return miner

    async def get_status(self, miner: Miner) -> MinerStatus:
        status = MinerStatus()

        # CGMiner API (BraiinsOS keeps it on 4028) — shared wire contract.
        apply_summary(status, first_block(await get_summary(miner.ip), "SUMMARY"))

        devs = await get_devs(miner.ip)
        if devs:
            boards = boards_from_devs(devs)
            miner.boards = boards
            status.temps.extend(b["temp"] for b in boards if b["temp"] > 0)

        return status

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        data = await api_get_pools(miner.ip)
        if data:
            pools = []
            for p in data.get("POOLS", []):
                pools.append(PoolConfig(
                    url=p.get("URL", ""),
                    worker=p.get("User", ""),
                    password=p.get("Pass", ""),
                ))
            if pools:
                return pools

        config_text = await self._read_bosminer_config(miner)
        if config_text is None:
            return []
        return _read_braiins_pool_config(config_text)

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        config_text = await self._read_bosminer_config(miner)
        if config_text is None:
            return False

        updated = _apply_braiins_pool_config(config_text, pools)
        if updated is None:
            return False
        return await self._write_bosminer_config(miner, updated)

    async def reboot(self, miner: Miner) -> bool:
        cred = miner.credentials or ("root", "")
        result = await ssh_command(miner.ip, cred[0], cred[1], "reboot", timeout=5.0)
        return result is not None

    async def get_logs(self, miner: Miner) -> str:
        cred = miner.credentials or ("root", "")
        # Modern BraiinsOS uses systemd journalctl; legacy path tried first for older 22.08 builds.
        result = await ssh_command(
            miner.ip, cred[0], cred[1],
            "tail -100 /var/log/bosminer/bosminer.log 2>/dev/null || journalctl -u bosminer -n 100 2>/dev/null",
        )
        return result or ""

    async def get_config(self, miner: Miner, key: str) -> str | None:
        config_text = await self._read_bosminer_config(miner)
        if config_text is None:
            return None
        return _read_braiins_toml_value(config_text, key)

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        config_text = await self._read_bosminer_config(miner)
        if config_text is None:
            return False

        updated = _apply_braiins_toml_value(config_text, key, value)
        if updated is None:
            return False
        return await self._write_bosminer_config(miner, updated)

    async def _read_bosminer_config(self, miner: Miner) -> str | None:
        cred = miner.credentials or ("root", "")
        result = await ssh_command(
            miner.ip, cred[0], cred[1],
            "test -f /etc/bosminer.toml && echo DCENT_BOSMINER_CONFIG_BEGIN && cat /etc/bosminer.toml",
        )
        if result:
            return _split_braiins_config_output(result)
        return None

    async def _write_bosminer_config(self, miner: Miner, config_text: str) -> bool:
        cred = miner.credentials or ("root", "")
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                newline="\n",
                prefix="dcent-bosminer-",
                suffix=".toml",
                delete=False,
            ) as tmp:
                tmp.write(config_text)
                tmp_path = Path(tmp.name)

            uploaded = await ssh_upload(
                miner.ip,
                cred[0],
                cred[1],
                tmp_path,
                REMOTE_BOSMINER_CONFIG_STAGING,
                timeout=30.0,
            )
            if not uploaded:
                return False

            cmd = (
                "cfg=/etc/bosminer.toml; "
                f"staged={REMOTE_BOSMINER_CONFIG_STAGING}; "
                "test -f \"$cfg\" || exit 1; "
                "test -s \"$staged\" || exit 1; "
                "backup=\"${cfg}.dcent-bak-$(date +%s)\"; "
                "cp \"$cfg\" \"$backup\" && "
                "cp \"$staged\" \"$cfg\" && "
                "chmod 0644 \"$cfg\" && "
                "sync && "
                "rm -f \"$staged\" && "
                "(killall -HUP bosminer 2>/dev/null || /etc/init.d/bosminer restart 2>/dev/null || true); "
                "echo DCENT_BOSMINER_CONFIG_UPDATED"
            )
            result = await ssh_command(miner.ip, cred[0], cred[1], cmd, timeout=20.0)
            return result is not None and "DCENT_BOSMINER_CONFIG_UPDATED" in result
        finally:
            if tmp_path:
                tmp_path.unlink(missing_ok=True)
