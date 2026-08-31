# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Password recovery — systematic credential testing across SSH and HTTP.

Tests all known default credentials for Bitmain, MicroBT, VNish, BraiinsOS,
and custom firmware. Reports which credentials work for each access method.
"""

from __future__ import annotations

from dataclasses import dataclass

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.credentials import ALL_CREDENTIALS
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.transport.http import http_get
from dcent_toolbox.utils.network import check_port


# Extended credential list for recovery (includes less common defaults)
RECOVERY_CREDENTIALS: list[tuple[str, str]] = [
    # Standard defaults
    ("root", ""),
    ("root", "root"),
    ("root", "admin"),
    ("root", "dcentral"),
    ("root", "miner"),
    ("root", "123456"),
    ("root", "password"),
    ("root", "antminer"),
    ("miner", "miner"),
    ("miner", ""),
    ("admin", "admin"),
    ("admin", ""),
    ("admin", "password"),
    # VNish variants
    ("root", "vnish"),
    # BraiinsOS variants
    ("root", "bos"),
    # LuxOS
    ("root", "luxos"),
    # ePIC
    ("root", "miner123"),
    # WhatsMiner
    ("root", "whatsminer"),
    # Canaan / Avalon
    ("root", "avalon"),
    ("admin", "1234"),
    # Common miner shop passwords
    ("root", "1234"),
    ("root", "admin1234"),
    ("root", "12345678"),
    ("root", "letmein"),
    ("root", "test"),
]


@dataclass
class CredentialResult:
    """Result of credential testing for a single miner."""
    ip: str
    ssh_creds: list[tuple[str, str]]
    http_creds: list[tuple[str, str]]
    http_digest_creds: list[tuple[str, str]]

    @property
    def has_any(self) -> bool:
        return bool(self.ssh_creds or self.http_creds or self.http_digest_creds)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "ssh": [{"user": u, "pass": p} for u, p in self.ssh_creds],
            "http_basic": [{"user": u, "pass": p} for u, p in self.http_creds],
            "http_digest": [{"user": u, "pass": p} for u, p in self.http_digest_creds],
        }


async def test_credentials(
    miner: Miner,
    extra_passwords: list[str] | None = None,
    test_ssh: bool = True,
    test_http: bool = True,
) -> CredentialResult:
    """Test all known credentials against a miner.

    Tests SSH (port 22), HTTP basic auth, and HTTP digest auth.
    Returns all working credential pairs.
    """
    creds_to_try = list(RECOVERY_CREDENTIALS)
    if extra_passwords:
        for pwd in extra_passwords:
            creds_to_try.insert(0, ("root", pwd))

    # Deduplicate
    seen = set()
    unique_creds = []
    for c in creds_to_try:
        if c not in seen:
            seen.add(c)
            unique_creds.append(c)

    result = CredentialResult(
        ip=miner.ip,
        ssh_creds=[],
        http_creds=[],
        http_digest_creds=[],
    )

    # Test SSH
    if test_ssh and await check_port(miner.ip, 22):
        for user, pwd in unique_creds:
            output = await ssh_command(miner.ip, user, pwd, "echo OK", timeout=5.0)
            if output and "OK" in output:
                result.ssh_creds.append((user, pwd))
                # Update miner credentials with first successful
                if not miner.credentials:
                    miner.credentials = (user, pwd)
                break  # One SSH credential is enough

    # Test HTTP digest auth (Bitmain stock)
    if test_http and await check_port(miner.ip, 80):
        for user, pwd in unique_creds:
            resp = await http_get(
                f"http://{miner.ip}/cgi-bin/get_system_info.cgi",
                username=user, password=pwd,
                timeout=3.0, digest_auth=True,
            )
            if resp and resp.status_code == 200:
                result.http_digest_creds.append((user, pwd))
                break

        # Test HTTP basic auth (some firmware)
        for user, pwd in unique_creds[:5]:  # Only test a few for basic
            resp = await http_get(
                f"http://{miner.ip}/",
                username=user, password=pwd,
                timeout=3.0, digest_auth=False,
            )
            if resp and resp.status_code == 200 and "401" not in resp.text:
                result.http_creds.append((user, pwd))
                break

    return result
