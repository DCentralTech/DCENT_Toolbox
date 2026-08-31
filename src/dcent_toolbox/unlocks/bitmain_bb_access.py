# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bitmain BB-platform SSH access — confirmed working on lab unit (2026-04-29).

Stock Bitmain Antminer firmware on BeagleBone Black control boards (S19j Pro
Dec 2022 confirmed; likely covers earlier S19/S17/T17 BB-platform builds too)
disables `root` SSH login two ways:
  1. `/etc/passwd` sets root's shell to `/bin/false`
  2. dropbear is started with `-w` flag (no root password login)

But there's a non-root account `miner` with UID 1000, /bin/sh, default
password `miner`. SSHing as `miner:miner` gives a working shell with
group memberships `admin(1000), test(1002), miner(1003)`.

This module:
  1. Confirms BB-platform stock Bitmain via `/cgi-bin/get_system_info.cgi`
     (HTTP digest with `root:root`)
  2. Discovers SSH credentials by trying `miner:miner` then the universal list
  3. Optionally fingerprints the unit (kernel, GPIO topology, ports, mounts)
     and reports privilege-escalation surface

After this returns success, callers can use `transport.ssh.ssh_command(...)`
and `transport.ssh.ssh_download(...)` (which now falls back to `cat|base64`
over exec channel for dropbear-without-sftp servers — see `transport/ssh.py`
`_paramiko_download_via_exec`).

Reference: research/vnish/79-live-probe-2026-04-29/
           STOCK_BITMAIN_BB_DEEP_INTEL.md
Memory:,
           ,
           
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Optional

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.transport.http import http_get
from dcent_toolbox.utils.network import check_port
from dcent_toolbox.utils.logging import log


# Ordered SSH credential candidates for stock Bitmain BB-platform.
# Lead with miner:miner — confirmed default 2026-04-29 on lab unit.
BB_SSH_CREDENTIALS: list[tuple[str, str]] = [
    ("miner", "miner"),
    ("miner", "root"),
    ("miner", "admin"),
    ("miner", "bitmain"),
    ("miner", "antminer"),
    ("miner", ""),
    ("admin", "admin"),
    ("admin", "miner"),
    ("bitmainer", "bitmainer"),
    ("root", "root"),       # older firmware where root was unrestricted
    ("root", "admin"),
]

# HTTP digest credentials for /cgi-bin/* (separate auth surface from SSH).
BB_HTTP_DIGEST_CREDENTIALS: list[tuple[str, str]] = [
    ("root", "root"),     # Stock Bitmain default
    ("root", "admin"),
    ("root", "bitmain"),
    ("root", "antminer"),
    ("root", ""),
    ("admin", "admin"),
]


@dataclass
class BBAccessResult:
    ip: str
    is_bb_platform: bool = False
    firmware_compile_time: str = ""        # e.g. "Mon Dec 26 17:19:30 CST 2022"
    kernel_version: str = ""                # e.g. "Linux 3.8.13+ #36 SMP ... am33xx"
    miner_type: str = ""                    # e.g. "Antminer S19j Pro"
    mac: str = ""
    hostname: str = ""

    ssh_user: Optional[str] = None
    ssh_password: Optional[str] = None
    ssh_uid: Optional[int] = None
    ssh_groups: list[str] = field(default_factory=list)
    ssh_has_sftp: bool = False              # dropbear ≤2019 = False
    ssh_root_locked: bool = True            # /bin/false + dropbear -w

    http_user: Optional[str] = None
    http_password: Optional[str] = None

    # Privilege-escalation surface as observed
    sudo_available: bool = False
    suid_bin_count: int = 0
    writable_system_files: int = 0
    privesc_path: Optional[str] = None      # populated if any path identified

    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "is_bb_platform": self.is_bb_platform,
            "firmware": {
                "compile_time": self.firmware_compile_time,
                "kernel": self.kernel_version,
                "miner_type": self.miner_type,
                "mac": self.mac,
                "hostname": self.hostname,
            },
            "ssh": {
                "user": self.ssh_user,
                "password": self.ssh_password,
                "uid": self.ssh_uid,
                "groups": self.ssh_groups,
                "has_sftp": self.ssh_has_sftp,
                "root_locked": self.ssh_root_locked,
            },
            "http_digest": {
                "user": self.http_user,
                "password": self.http_password,
            },
            "privesc": {
                "sudo_available": self.sudo_available,
                "suid_bin_count": self.suid_bin_count,
                "writable_system_files": self.writable_system_files,
                "path": self.privesc_path,
            },
            "notes": self.notes,
        }


async def _try_http_digest(ip: str, timeout: float = 3.0) -> tuple[Optional[str], Optional[str], dict]:
    """Try HTTP digest creds against /cgi-bin/get_system_info.cgi.
    Returns (user, password, parsed_json) on success, (None, None, {}) on fail.
    """
    if not await check_port(ip, 80, timeout=2.0):
        return None, None, {}
    for user, pw in BB_HTTP_DIGEST_CREDENTIALS:
        resp = await http_get(
            f"http://{ip}/cgi-bin/get_system_info.cgi",
            username=user, password=pw,
            timeout=timeout, digest_auth=True,
        )
        if resp and resp.status_code == 200:
            try:
                data = json.loads(resp.text)
                return user, pw, data
            except json.JSONDecodeError:
                return user, pw, {}
    return None, None, {}


async def _try_ssh(ip: str, timeout: float = 5.0) -> tuple[Optional[str], Optional[str]]:
    """Try BB-platform SSH credentials. Returns (user, password) on success."""
    if not await check_port(ip, 22, timeout=2.0):
        return None, None
    for user, pw in BB_SSH_CREDENTIALS:
        out = await ssh_command(ip, user, pw, "echo DCENT_OK", timeout=timeout)
        if out and "DCENT_OK" in out:
            return user, pw
    return None, None


async def gain_access(
    miner: Miner,
    fingerprint: bool = True,
) -> BBAccessResult:
    """Confirm Bitmain BB-platform + discover SSH/HTTP credentials.

    On success, `miner.credentials` is populated with the working SSH pair
    (so subsequent transport calls work transparently). HTTP digest pair is
    stored on the result object.

    `fingerprint=True` runs a small set of read-only probes after SSH access
    to populate the privesc surface fields. Set False for a quick discovery-only
    pass.
    """
    result = BBAccessResult(ip=miner.ip)

    # 1. HTTP digest fingerprint (also confirms BB platform via kernel string)
    http_user, http_pw, sysinfo = await _try_http_digest(miner.ip)
    if http_user:
        result.http_user = http_user
        result.http_password = http_pw
        result.firmware_compile_time = sysinfo.get("system_filesystem_version", "")
        result.kernel_version = sysinfo.get("system_kernel_version", "")
        result.miner_type = sysinfo.get("minertype", "")
        result.mac = sysinfo.get("macaddr", "")
        result.hostname = sysinfo.get("hostname", "")
        # Cortex-A8 + AM335x + 3.8.13 ≈ BB-platform stock Bitmain
        kv = result.kernel_version.lower()
        if "am33" in kv or "3.8.13" in kv:
            result.is_bb_platform = True
            result.notes.append("BB-platform inferred from kernel string")
    else:
        result.notes.append("HTTP digest /cgi-bin/get_system_info.cgi rejected all default creds")

    # 2. SSH credential discovery
    ssh_user, ssh_pw = await _try_ssh(miner.ip)
    if ssh_user:
        result.ssh_user = ssh_user
        result.ssh_password = ssh_pw
        miner.credentials = (ssh_user, ssh_pw)
        # has_ssh is a derived property on Miner; setting credentials is enough
        result.notes.append(f"SSH access as {ssh_user}")
    else:
        result.notes.append("No SSH credential worked from BB candidate list")
        return result

    # 3. (Optional) lightweight fingerprint as the SSH-able user
    if not fingerprint:
        return result

    out = await ssh_command(miner.ip, ssh_user, ssh_pw,
                            "id; echo ---; sudo -n -l 2>&1 | head -5; echo ---; "
                            "find / -perm -4000 -type f 2>/dev/null | wc -l; "
                            "find /etc /usr -writable -type f 2>/dev/null | wc -l; "
                            "uname -a; echo '---SFTP---'; "
                            "[ -x /usr/lib/sftp-server -o -x /usr/libexec/sftp-server ] && echo HAS_SFTP || echo NO_SFTP",
                            timeout=10.0)
    if out:
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("uid="):
                # uid=1000(miner) gid=1000(admin) groups=1000(admin),1002(test),1003(miner)
                try:
                    result.ssh_uid = int(line.split("uid=", 1)[1].split("(", 1)[0])
                except (ValueError, IndexError):
                    pass
                if "groups=" in line:
                    grp_part = line.split("groups=", 1)[1]
                    for g in grp_part.split(","):
                        nm = g.strip().split("(", 1)[-1].rstrip(")")
                        if nm: result.ssh_groups.append(nm)
            if "sudo" in line.lower() and "may run" in line.lower():
                result.sudo_available = True
        # Numeric counts on their own lines
        nums = [l.strip() for l in out.splitlines() if l.strip().isdigit()]
        if len(nums) >= 1:
            try: result.suid_bin_count = int(nums[0])
            except ValueError: pass
        if len(nums) >= 2:
            try: result.writable_system_files = int(nums[1])
            except ValueError: pass
        result.ssh_has_sftp = "HAS_SFTP" in out

    # Root-locked check: confirm via /etc/passwd
    pwout = await ssh_command(miner.ip, ssh_user, ssh_pw,
                              "grep '^root:' /etc/passwd 2>/dev/null", timeout=5.0)
    if pwout and "/bin/false" in pwout:
        result.ssh_root_locked = True
        result.notes.append("root has /bin/false (no shell login)")
    elif pwout and "/bin/sh" in pwout:
        result.ssh_root_locked = False
        result.notes.append("root has /bin/sh — try root SSH directly")

    # Privesc heuristic: if no SUID, no sudo, no writable system files →
    # remaining paths are kernel unlock OR daemon binary RE.
    if (result.suid_bin_count == 0 and not result.sudo_available
            and result.writable_system_files == 0):
        result.privesc_path = None
        result.notes.append(
            "No standard privesc primitive — escalation requires kernel CVE "
            "(3.8.13 → DirtyCow CVE-2016-5195) or RE of daemons/monitor-ipsig "
            "binaries (see binaries/ in research dir)"
        )
    else:
        if result.sudo_available:
            result.privesc_path = "sudo"
        elif result.suid_bin_count:
            result.privesc_path = "suid_bin_audit_required"
        elif result.writable_system_files:
            result.privesc_path = "writable_system_file_audit_required"

    return result


__all__ = [
    "BBAccessResult",
    "BB_SSH_CREDENTIALS",
    "BB_HTTP_DIGEST_CREDENTIALS",
    "gain_access",
]
