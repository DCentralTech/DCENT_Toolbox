# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""VNish probe — extract data from VNish-running miners.

Captures VNish API data, configuration, logs, and EEPROM dumps
from miners running VNish firmware. Useful for reverse engineering
and migration to DCENTos.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import httpx

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.utils.logging import log


@dataclass
class VNishProbeResult:
    """Complete VNish probe data extraction."""
    ip: str
    api_info: dict = field(default_factory=dict)
    api_summary: dict = field(default_factory=dict)
    api_pools: dict = field(default_factory=dict)
    api_settings: dict = field(default_factory=dict)
    eeprom_data: dict[str, str] = field(default_factory=dict)  # bus:addr -> hex
    config_files: dict[str, str] = field(default_factory=dict)
    process_list: str = ""
    network_info: str = ""
    dmesg: str = ""

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "api": {
                "info": self.api_info,
                "summary": self.api_summary,
                "pools": self.api_pools,
                "settings": self.api_settings,
            },
            "eeprom": self.eeprom_data,
            "config_files": self.config_files,
        }


async def probe_vnish(
    miner: Miner,
    password: str | None = None,
) -> VNishProbeResult:
    """Full data extraction from a VNish miner.

    Captures:
    - VNish REST API data (info, summary, pools, settings)
    - EEPROM hex dumps from all hash board I2C addresses
    - Configuration files
    - Process list and network info
    """
    result = VNishProbeResult(ip=miner.ip)

    # --- VNish API extraction ---
    api_password = password or "admin"
    token = None

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                f"http://{miner.ip}/api/v1/unlock",
                json={"pw": api_password},
            )
            if resp.status_code == 200:
                token = resp.json().get("token")
    # ValueError covers json.JSONDecodeError + UnicodeDecodeError: a 200 with a
    # non-JSON body (e.g. a non-VNish device at the same IP) must not crash the
    # probe (A2b-03).
    except (httpx.HTTPError, OSError, ValueError):
        pass

    if token:
        headers = {"Authorization": f"Bearer {token}"}

        # Core endpoints (stored on result object)
        core_endpoints = {
            "api_info": "/api/v1/info",
            "api_summary": "/api/v1/summary",
            "api_pools": "/api/v1/pools",
            "api_settings": "/api/v1/settings",
        }

        # Extended RE endpoints (stored in api_info dict for archival)
        extended_endpoints = [
            "/api/v1/chains",
            "/api/v1/chains/factory-info",
            "/api/v1/model",
            "/api/v1/status",
            "/api/v1/autotune/presets",
            "/api/v1/perf-summary",
            "/api/v1/metrics",
            "/api/v1/chips",
            "/api/v1/logs/miner",
            "/api/v1/logs/system",
        ]

        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                for attr, endpoint in core_endpoints.items():
                    try:
                        resp = await client.get(
                            f"http://{miner.ip}{endpoint}",
                            headers=headers,
                        )
                        if resp.status_code == 200:
                            setattr(result, attr, resp.json())
                    except Exception:
                        pass

                # Extended endpoints — store all in api_info under "extended" key
                extended_data = {}
                for endpoint in extended_endpoints:
                    try:
                        resp = await client.get(
                            f"http://{miner.ip}{endpoint}",
                            headers=headers,
                        )
                        if resp.status_code == 200:
                            key = endpoint.split("/")[-1]
                            extended_data[key] = resp.json()
                    except Exception:
                        pass
                if extended_data:
                    result.api_info["extended"] = extended_data
        except Exception:
            pass

    # --- SSH-based extraction ---
    creds = get_credentials(password=password)
    user, pwd = None, None
    if miner.has_ssh:
        for u, p in creds:
            output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
            if output and "OK" in output:
                user, pwd = u, p
                break

    if user:
        # EEPROM dumps from hash board I2C addresses
        for bus in range(0, 10):
            for addr in [0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57]:
                cmd = (
                    f"i2cdump -y {bus} {addr:#x} b 2>/dev/null | "
                    f"grep -E '^[0-9a-f]' | cut -d: -f2 | tr -d ' '"
                )
                output = await ssh_command(miner.ip, user, pwd, cmd, timeout=5.0)
                if output and len(output.strip()) > 10:
                    result.eeprom_data[f"i2c-{bus}:{addr:#x}"] = output.strip()

            # If no devices found on this bus, skip remaining addresses
            if not any(k.startswith(f"i2c-{bus}:") for k in result.eeprom_data):
                break

        # Config files
        config_paths = [
            "/config/bmminer.conf",
            "/config/cgminer.conf",
            "/config/network.conf",
            "/vnish/config.json",
            "/etc/default/dropbear",
        ]
        for path in config_paths:
            output = await ssh_command(miner.ip, user, pwd, f"cat {path} 2>/dev/null")
            if output and output.strip():
                result.config_files[path] = output

        # System info
        output = await ssh_command(miner.ip, user, pwd, "ps w 2>/dev/null")
        if output:
            result.process_list = output

        output = await ssh_command(
            miner.ip, user, pwd,
            "ifconfig 2>/dev/null; ip addr 2>/dev/null",
        )
        if output:
            result.network_info = output

        output = await ssh_command(miner.ip, user, pwd, "dmesg | tail -50 2>/dev/null")
        if output:
            result.dmesg = output

    return result
