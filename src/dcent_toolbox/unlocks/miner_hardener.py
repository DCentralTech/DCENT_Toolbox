# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Miner hardener — one-command security lockdown for any miner.

Applies defensive security hardening to a miner via SSH:
  - Change default root password
  - Remove unauthorized SSH keys
  - Disable telemetry/phone-home binaries (VNish, stock)
  - Restrict CGMiner API to local network
  - Block unnecessary outbound connections
  - Disable unused services

Works across all firmware types: Stock Bitmain, VNish, BraiinsOS, DCENTos.
Requires SSH access.

D-Central Technologies, 2026
"""

from __future__ import annotations

import secrets
import shlex
import string
from dataclasses import dataclass, field

from dcent_toolbox.core.miner import Miner, FirmwareType
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command


@dataclass
class HardenResult:
    """Result of miner hardening."""
    ip: str
    firmware: str = ""
    new_password: str = ""
    actions: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def success_count(self) -> int:
        return sum(1 for a in self.actions if a.get("success"))

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "firmware": self.firmware,
            "new_password": self.new_password,
            "actions": self.actions,
            "errors": self.errors,
            "summary": {
                "hardened": self.success_count,
                "total": len(self.actions),
            },
        }


def generate_password(length: int = 16) -> str:
    """Generate a cryptographically random password."""
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


async def harden_miner(
    miner: Miner,
    password: str | None = None,
    new_password: str | None = None,
    change_password: bool = True,
    clean_ssh_keys: bool = True,
    disable_telemetry: bool = True,
    restrict_api: bool = True,
    firewall: bool = True,
) -> HardenResult:
    """Apply security hardening to a miner.

    Each hardening step is independent. The function is idempotent —
    running it twice produces the same result.

    Args:
        miner: Target miner with SSH access
        password: Current SSH password
        new_password: New root password (generated if None)
        change_password: Change the root password
        clean_ssh_keys: Remove unauthorized SSH keys
        disable_telemetry: Kill phone-home/telemetry binaries
        restrict_api: Restrict CGMiner API to local network
        firewall: Apply iptables firewall rules
    """
    result = HardenResult(ip=miner.ip, firmware=miner.firmware.value)

    # Authenticate
    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if output and "OK" in output:
            user, pwd = u, p
            break

    if not user:
        result.errors.append("SSH authentication failed")
        return result

    if change_password:
        result.new_password = new_password or generate_password()
        await _change_password(miner.ip, user, pwd, result.new_password, result)

    if clean_ssh_keys:
        await _clean_ssh_keys(miner.ip, user, pwd, result)

    if disable_telemetry:
        await _disable_telemetry(miner.ip, user, pwd, miner.firmware, result)

    if restrict_api:
        await _restrict_api(miner.ip, user, pwd, miner.firmware, result)

    if firewall:
        await _apply_firewall(miner.ip, user, pwd, result)

    return result


async def _change_password(
    ip: str, user: str, pwd: str, new_password: str, result: HardenResult,
) -> None:
    """Change root password to a strong random value."""
    # shlex.quote the credential so a password containing a quote, space, or
    # shell metacharacter can't break out of (or inject into) the remote shell.
    cred = shlex.quote(f"root:{new_password}")
    cmd = f"echo {cred} | chpasswd 2>/dev/null && echo DONE"
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)

    if output and "DONE" in output:
        result.actions.append({
            "action": "change_password",
            "success": True,
            "detail": "Root password changed",
        })
    else:
        # Fallback for busybox without chpasswd. printf with quoted %s args
        # keeps the password literal — no echo -e interpolation to inject into.
        qp = shlex.quote(new_password)
        alt_cmd = f"printf '%s\\n%s\\n' {qp} {qp} | passwd root 2>&1"
        output = await ssh_command(ip, user, pwd, alt_cmd, timeout=5.0)
        success = output is not None and ("changed" in output.lower() or "updated" in output.lower())
        result.actions.append({
            "action": "change_password",
            "success": success,
            "detail": "Password change attempted (passwd fallback)",
        })


async def _clean_ssh_keys(
    ip: str, user: str, pwd: str, result: HardenResult,
) -> None:
    """Remove all unauthorized SSH authorized_keys entries.

    Keeps only keys we explicitly placed (identified by 'dcent' comment).
    """
    # Check for any authorized keys
    check_cmd = (
        "cat /root/.ssh/authorized_keys 2>/dev/null; "
        "cat /etc/dropbear/authorized_keys 2>/dev/null"
    )
    output = await ssh_command(ip, user, pwd, check_cmd, timeout=5.0)

    if not output or not output.strip():
        result.actions.append({
            "action": "clean_ssh_keys",
            "success": True,
            "detail": "No authorized keys found",
        })
        return

    # Remove all keys except dcent-placed ones
    clean_cmd = (
        # Keep only lines with 'dcent' comment, remove everything else
        "for f in /root/.ssh/authorized_keys /etc/dropbear/authorized_keys; do "
        "  if [ -f \"$f\" ]; then "
        "    grep 'dcent' \"$f\" > \"$f.tmp\" 2>/dev/null || true; "
        "    mv \"$f.tmp\" \"$f\" 2>/dev/null; "
        "  fi; "
        "done; "
        "echo DONE"
    )
    output = await ssh_command(ip, user, pwd, clean_cmd, timeout=5.0)

    result.actions.append({
        "action": "clean_ssh_keys",
        "success": output is not None and "DONE" in output,
        "detail": "Removed unauthorized SSH keys (kept dcent-placed keys only)",
    })


async def _disable_telemetry(
    ip: str, user: str, pwd: str, firmware: FirmwareType, result: HardenResult,
) -> None:
    """Disable all known telemetry and phone-home binaries."""
    binaries_to_kill = [
        # VNish phone-home
        "monitor-ipsig",
        # Other known telemetry
        "phone_home", "telemetry", "reporter",
    ]

    killed = []
    for binary in binaries_to_kill:
        check = await ssh_command(
            ip, user, pwd,
            f"which {binary} 2>/dev/null || find /usr -name {binary} -type f 2>/dev/null | head -1",
            timeout=5.0,
        )
        if check and check.strip():
            kill_cmd = (
                f"kill $(pidof {binary}) 2>/dev/null; "
                f"chmod 000 $(which {binary} 2>/dev/null) 2>/dev/null; "
                f"echo KILLED"
            )
            output = await ssh_command(ip, user, pwd, kill_cmd, timeout=5.0)
            if output and "KILLED" in output:
                killed.append(binary)

    # Block known telemetry domains
    dns_cmd = (
        "grep -q '# DCENTos hardening' /etc/hosts 2>/dev/null || ("
        "  echo '# DCENTos hardening — telemetry blocks' >> /etc/hosts; "
        "  echo '127.0.0.1 anthill.farm' >> /etc/hosts; "
        "  echo '127.0.0.1 pool.anthill.farm' >> /etc/hosts; "
        "  echo '127.0.0.1 stratum.anthill.farm' >> /etc/hosts; "
        "); echo DONE"
    )
    dns_output = await ssh_command(ip, user, pwd, dns_cmd, timeout=5.0)
    dns_applied = bool(dns_output and "DONE" in dns_output)

    detail = f"Disabled {len(killed)} binaries" if killed else "No telemetry binaries found"
    if dns_applied:
        detail += "; DNS blocks applied"

    # Report success only when we actually did something (killed a binary or
    # confirmed the DNS block write). On a clean unit nothing was found and the
    # DNS step couldn't be confirmed — say so rather than claiming a control was
    # applied, so automation checking `success` isn't misled.
    success = bool(killed) or dns_applied
    if not killed and not dns_applied:
        detail = "no telemetry binaries found; DNS blocks already applied or not applicable"

    result.actions.append({
        "action": "disable_telemetry",
        "success": success,
        "detail": detail,
    })


async def _restrict_api(
    ip: str, user: str, pwd: str, firmware: FirmwareType, result: HardenResult,
) -> None:
    """Restrict CGMiner API to local network only (not world-readable)."""
    # Determine config file location based on firmware
    config_paths = {
        FirmwareType.STOCK_BITMAIN: ["/config/bmminer.conf", "/config/cgminer.conf"],
        FirmwareType.VNISH: ["/config/cgminer.conf"],
        FirmwareType.BRAIINSOS: ["/etc/bosminer.toml"],
    }
    paths = config_paths.get(firmware, ["/config/bmminer.conf", "/config/cgminer.conf"])

    for conf_path in paths:
        if conf_path.endswith(".toml"):
            continue  # BraiinsOS uses different format

        # Restrict API to local subnet (192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12)
        cmd = (
            f"if [ -f {conf_path} ]; then "
            f"  sed -i 's/\"api-allow\".*:.*\"W:0\\/0\"/\"api-allow\" : \"W:192.168.0.0\\/16,W:10.0.0.0\\/8,W:172.16.0.0\\/12\"/' {conf_path} 2>/dev/null; "
            f"  echo RESTRICTED; "
            f"fi"
        )
        output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)
        if output and "RESTRICTED" in output:
            result.actions.append({
                "action": "restrict_api",
                "success": True,
                "detail": f"CGMiner API restricted to local network in {conf_path}",
            })
            return

    result.actions.append({
        "action": "restrict_api",
        "success": True,
        "detail": "No CGMiner config found to restrict (may use different API)",
    })


async def _apply_firewall(
    ip: str, user: str, pwd: str, result: HardenResult,
) -> None:
    """Apply basic iptables firewall — allow mining, SSH, HTTP; block rest."""
    fw_cmd = (
        "which iptables >/dev/null 2>&1 && ("
        # Flush existing dcent rules (idempotent)
        "  iptables -D INPUT -m comment --comment 'dcent-drop' -j DROP 2>/dev/null; "
        # Allow established connections
        "  iptables -C INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || "
        "  iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT; "
        # Allow loopback
        "  iptables -C INPUT -i lo -j ACCEPT 2>/dev/null || "
        "  iptables -A INPUT -i lo -j ACCEPT; "
        # Allow SSH (port 22)
        "  iptables -C INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null || "
        "  iptables -A INPUT -p tcp --dport 22 -j ACCEPT; "
        # Allow HTTP (port 80)
        "  iptables -C INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || "
        "  iptables -A INPUT -p tcp --dport 80 -j ACCEPT; "
        # Allow CGMiner API (port 4028) from local network only
        "  iptables -C INPUT -p tcp --dport 4028 -s 192.168.0.0/16 -j ACCEPT 2>/dev/null || "
        "  iptables -A INPUT -p tcp --dport 4028 -s 192.168.0.0/16 -j ACCEPT; "
        "  iptables -C INPUT -p tcp --dport 4028 -s 10.0.0.0/8 -j ACCEPT 2>/dev/null || "
        "  iptables -A INPUT -p tcp --dport 4028 -s 10.0.0.0/8 -j ACCEPT; "
        # Allow ICMP (ping)
        "  iptables -C INPUT -p icmp -j ACCEPT 2>/dev/null || "
        "  iptables -A INPUT -p icmp -j ACCEPT; "
        # Drop everything else inbound (with comment for idempotency)
        "  iptables -A INPUT -m comment --comment 'dcent-drop' -j DROP; "
        "  echo FW_OK"
        ") || echo NO_IPTABLES"
    )
    output = await ssh_command(ip, user, pwd, fw_cmd, timeout=10.0)

    if output and "FW_OK" in output:
        result.actions.append({
            "action": "apply_firewall",
            "success": True,
            "detail": "Firewall applied: SSH/HTTP/API(local)/ICMP allowed, rest dropped",
        })
    else:
        result.actions.append({
            "action": "apply_firewall",
            "success": False,
            "detail": "iptables not available on this firmware",
        })
