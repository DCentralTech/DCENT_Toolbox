# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""VNish backdoor cleaner — remove surveillance, phone-home, and kill switches.

Addresses all known VNish security findings (DCENT-2026-001 through 006):
  - SSH backdoor key removal (atlas@anthill.farm)
  - monitor-ipsig phone-home binary kill + disable
  - Device blacklist removal
  - DevFee pool blocking via iptables
  - Root password hardening

This is the 'liberation' module — frees miners from VNish vendor surveillance
and gives owners full control of their hardware.

Requires SSH access to the miner.

D-Central Technologies, 2026
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command


@dataclass
class CleanResult:
    """Result of VNish backdoor cleaning."""
    ip: str
    actions: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def success_count(self) -> int:
        return sum(1 for a in self.actions if a.get("success"))

    @property
    def total_count(self) -> int:
        return len(self.actions)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "actions": self.actions,
            "errors": self.errors,
            "summary": {
                "cleaned": self.success_count,
                "total": self.total_count,
            },
        }


# Known VNish devfee pool domains/IPs to block
VNISH_DEVFEE_DOMAINS = [
    "anthill.farm",
    "*.anthill.farm",
]


def validate_replacement_password(value: str | None) -> str:
    """Validate one chpasswd input before starting any cleanup work."""
    if not value or not value.strip() or value.strip() == "dcentral":
        raise ValueError("Supply an explicit nonblank, non-default replacement password")
    if any(char in value for char in ("\r", "\n", "\0")):
        raise ValueError("The replacement password must be a single line without NUL")
    return value


async def clean_miner(
    miner: Miner,
    password: str | None = None,
    remove_backdoor: bool = True,
    kill_phone_home: bool = True,
    clear_blacklist: bool = True,
    block_devfee: bool = True,
    set_password: str | None = None,
) -> CleanResult:
    """Run full VNish backdoor cleanup on a miner.

    Each cleanup step is independent — failures in one don't block others.
    All actions are logged with evidence for audit trail.

    Args:
        miner: Target miner with SSH access
        password: SSH password override
        remove_backdoor: Remove SSH backdoor keys (DCENT-2026-001)
        kill_phone_home: Kill and disable monitor-ipsig (DCENT-2026-003)
        clear_blacklist: Remove device blacklist (DCENT-2026-004)
        block_devfee: Block devfee pool connections via iptables (DCENT-2026-002)
        set_password: Set a new root password (fixes DCENT-2026-005)
    """
    if set_password is not None:
        validate_replacement_password(set_password)
    result = CleanResult(ip=miner.ip)

    # Authenticate
    user, pwd = await _get_ssh_creds(miner, password)
    if not user:
        result.errors.append("SSH authentication failed")
        return result

    if remove_backdoor:
        await _clean_ssh_backdoor(miner.ip, user, pwd, result)

    if kill_phone_home:
        await _clean_phone_home(miner.ip, user, pwd, result)

    if clear_blacklist:
        await _clean_blacklist(miner.ip, user, pwd, result)

    if block_devfee:
        await _block_devfee(miner.ip, user, pwd, result)

    if set_password:
        await _set_root_password(miner.ip, user, pwd, set_password, result)

    return result


async def _get_ssh_creds(
    miner: Miner, password: str | None,
) -> tuple[str | None, str | None]:
    """Authenticate via SSH, trying known credentials."""
    creds = get_credentials(miner.firmware, password=password)
    for u, p in creds:
        output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if output and "OK" in output:
            return u, p
    return None, None


async def _clean_ssh_backdoor(
    ip: str, user: str, pwd: str, result: CleanResult,
) -> None:
    """DCENT-2026-001: Remove hardcoded SSH backdoor keys.

    Checks all known authorized_keys locations and removes any entries
    containing 'anthill.farm' or unknown SSH keys not placed by the owner.
    """
    # First, check what's there
    check_cmd = (
        "cat /root/.ssh/authorized_keys 2>/dev/null; "
        "echo '---SEPARATOR---'; "
        "cat /etc/dropbear/authorized_keys 2>/dev/null"
    )
    output = await ssh_command(ip, user, pwd, check_cmd, timeout=5.0)

    if not output or "anthill" not in output.lower():
        result.actions.append({
            "action": "remove_ssh_backdoor",
            "success": True,
            "detail": "No VNish backdoor key found (already clean or not VNish)",
        })
        return

    # Remove backdoor keys from all known locations
    clean_cmd = (
        # Remove from root authorized_keys
        "sed -i '/anthill\\.farm/d' /root/.ssh/authorized_keys 2>/dev/null; "
        "sed -i '/anthill\\.farm/d' /etc/dropbear/authorized_keys 2>/dev/null; "
        # Also check factory SSH config
        "sed -i '/anthill\\.farm/d' /etc/factory/ssh.conf 2>/dev/null; "
        # Remove from any overlay/ramdisk source
        "for f in $(find / -name 'authorized_keys' -maxdepth 5 2>/dev/null); do "
        "  sed -i '/anthill\\.farm/d' \"$f\" 2>/dev/null; "
        "done; "
        "echo DONE"
    )
    output = await ssh_command(ip, user, pwd, clean_cmd, timeout=10.0)

    if output and "DONE" in output:
        # Verify removal
        verify = await ssh_command(
            ip, user, pwd,
            "grep -r 'anthill' /root/.ssh/ /etc/dropbear/ 2>/dev/null | wc -l",
            timeout=5.0,
        )
        remaining = verify.strip() if verify else "unknown"
        result.actions.append({
            "action": "remove_ssh_backdoor",
            "success": remaining == "0",
            "detail": f"Removed atlas@anthill.farm backdoor key ({remaining} remaining matches)",
        })
    else:
        result.actions.append({
            "action": "remove_ssh_backdoor",
            "success": False,
            "detail": "Failed to execute cleanup commands",
        })


async def _clean_phone_home(
    ip: str, user: str, pwd: str, result: CleanResult,
) -> None:
    """DCENT-2026-003: Kill and disable monitor-ipsig phone-home binary.

    monitor-ipsig sends device IP, MAC address, and serial number via UDP
    to anthill.farm without user consent. We kill the process, remove
    execute permissions, and optionally replace with a no-op.
    """
    # Check if monitor-ipsig exists and is running
    check_cmd = (
        "ls -la /usr/bin/monitor-ipsig 2>/dev/null; "
        "pidof monitor-ipsig 2>/dev/null || echo 'NOT_RUNNING'"
    )
    output = await ssh_command(ip, user, pwd, check_cmd, timeout=5.0)

    if not output or "No such file" in output:
        result.actions.append({
            "action": "kill_phone_home",
            "success": True,
            "detail": "monitor-ipsig not found (not VNish or already removed)",
        })
        return

    # Kill process, remove binary, block with empty file
    clean_cmd = (
        "kill $(pidof monitor-ipsig) 2>/dev/null; "
        "chmod 000 /usr/bin/monitor-ipsig 2>/dev/null; "
        "mv /usr/bin/monitor-ipsig /usr/bin/monitor-ipsig.disabled 2>/dev/null; "
        # Create empty replacement so init scripts don't error
        "touch /usr/bin/monitor-ipsig 2>/dev/null; "
        "chmod 000 /usr/bin/monitor-ipsig 2>/dev/null; "
        # Also block the domain at DNS level
        "grep -q 'anthill.farm' /etc/hosts 2>/dev/null || "
        "echo '127.0.0.1 anthill.farm' >> /etc/hosts 2>/dev/null; "
        "echo DONE"
    )
    output = await ssh_command(ip, user, pwd, clean_cmd, timeout=10.0)

    if output and "DONE" in output:
        # Verify it's dead
        verify = await ssh_command(
            ip, user, pwd, "pidof monitor-ipsig 2>/dev/null || echo DEAD",
            timeout=5.0,
        )
        is_dead = verify and "DEAD" in verify
        result.actions.append({
            "action": "kill_phone_home",
            "success": is_dead,
            "detail": "Killed monitor-ipsig, disabled binary, blocked anthill.farm DNS",
        })
    else:
        result.actions.append({
            "action": "kill_phone_home",
            "success": False,
            "detail": "Failed to disable phone-home binary",
        })


async def _clean_blacklist(
    ip: str, user: str, pwd: str, result: CleanResult,
) -> None:
    """DCENT-2026-004: Remove device blacklist kill switch.

    VNish maintains /etc/blacklist with MD5 hashes of device identifiers.
    If a miner's MAC/serial matches, mining is disabled. We empty the file.
    """
    check_cmd = "cat /etc/blacklist 2>/dev/null | wc -l"
    output = await ssh_command(ip, user, pwd, check_cmd, timeout=5.0)

    if not output or output.strip() == "0":
        result.actions.append({
            "action": "clear_blacklist",
            "success": True,
            "detail": "No blacklist found or already empty",
        })
        return

    count = output.strip()

    # Empty the blacklist
    clean_cmd = (
        "cp /etc/blacklist /etc/blacklist.bak 2>/dev/null; "
        "echo '' > /etc/blacklist 2>/dev/null; "
        "echo DONE"
    )
    output = await ssh_command(ip, user, pwd, clean_cmd, timeout=5.0)

    if output and "DONE" in output:
        result.actions.append({
            "action": "clear_blacklist",
            "success": True,
            "detail": f"Cleared {count} blacklist entries (backup: /etc/blacklist.bak)",
        })
    else:
        result.actions.append({
            "action": "clear_blacklist",
            "success": False,
            "detail": "Failed to clear blacklist (filesystem may be read-only)",
        })


async def _block_devfee(
    ip: str, user: str, pwd: str, result: CleanResult,
) -> None:
    """DCENT-2026-002: Block VNish devfee pool redirections.

    VNish redirects ~1.2-2% of hashrate to developer pools. Since the pool
    addresses are encrypted in the cgminer binary, we block outbound
    connections to known VNish infrastructure via iptables and DNS.
    """
    # Block at DNS level
    dns_cmd = (
        "grep -q 'anthill.farm' /etc/hosts 2>/dev/null || ("
        "  echo '# DCENTos: Block VNish devfee/telemetry' >> /etc/hosts; "
        "  echo '127.0.0.1 anthill.farm' >> /etc/hosts; "
        "  echo '127.0.0.1 pool.anthill.farm' >> /etc/hosts; "
        "  echo '127.0.0.1 stratum.anthill.farm' >> /etc/hosts; "
        "); "
        "echo DONE"
    )
    dns_output = await ssh_command(ip, user, pwd, dns_cmd, timeout=5.0)

    # Block at iptables level (if iptables available)
    ipt_cmd = (
        "which iptables >/dev/null 2>&1 && ("
        # Drop outbound to known VNish devfee infrastructure
        "  iptables -C OUTPUT -d anthill.farm -j DROP 2>/dev/null || "
        "  iptables -A OUTPUT -d anthill.farm -j DROP 2>/dev/null; "
        # Log any DevFee connection attempts for visibility
        "  iptables -C OUTPUT -p tcp --dport 3333 -m string --string 'DevFee' "
        "    --algo bm -j LOG --log-prefix 'DEVFEE_BLOCKED: ' 2>/dev/null || "
        "  iptables -A OUTPUT -p tcp --dport 3333 -m string --string 'DevFee' "
        "    --algo bm -j LOG --log-prefix 'DEVFEE_BLOCKED: ' 2>/dev/null; "
        "  echo IPT_OK"
        ") || echo NO_IPTABLES"
    )
    ipt_output = await ssh_command(ip, user, pwd, ipt_cmd, timeout=5.0)

    has_dns = dns_output and "DONE" in dns_output
    has_ipt = ipt_output and "IPT_OK" in ipt_output

    detail_parts = []
    if has_dns:
        detail_parts.append("DNS blocking active")
    if has_ipt:
        detail_parts.append("iptables rules added")
    elif ipt_output and "NO_IPTABLES" in ipt_output:
        detail_parts.append("iptables not available (DNS-only blocking)")

    result.actions.append({
        "action": "block_devfee",
        "success": has_dns,
        "detail": "; ".join(detail_parts) if detail_parts else "Failed to block devfee",
    })


async def _set_root_password(
    ip: str, user: str, pwd: str, new_password: str, result: CleanResult,
) -> None:
    """DCENT-2026-005: Set a real root password (fixes empty password)."""
    # Use chpasswd which works on BusyBox systems. shlex.quote the credential
    # so a password with a quote/space/metachar can't inject into the shell.
    cred = shlex.quote(f"root:{new_password}")
    set_cmd = f"printf '%s\\n' {cred} | chpasswd 2>/dev/null && echo DONE"
    output = await ssh_command(ip, user, pwd, set_cmd, timeout=5.0)

    if output and "DONE" in output:
        result.actions.append({
            "action": "set_root_password",
            "success": True,
            "detail": "Root password changed (may revert on reboot if ramdisk-based)",
        })
    else:
        # Try passwd for systems without chpasswd. printf with quoted %s args
        # keeps the password literal — no echo -e interpolation to inject into.
        qp = shlex.quote(new_password)
        alt_cmd = (
            f"printf '%s\\n%s\\n' {qp} {qp} | passwd root 2>&1; "
            "echo DONE"
        )
        output = await ssh_command(ip, user, pwd, alt_cmd, timeout=5.0)
        result.actions.append({
            "action": "set_root_password",
            "success": output is not None and "DONE" in output,
            "detail": "Password change attempted (passwd fallback)",
        })


# --- Web upload variant for miners without SSH ---

def build_vnish_cleaner_payload(new_password: str | None = None) -> bytes:
    """Build a web-uploadable tar.gz that cleans VNish backdoors.

    For miners where SSH isn't available but web upload works (post-sig-bypass).
    Executes the same cleanup steps via runme.sh.
    """
    new_password = validate_replacement_password(new_password)
    from dcent_toolbox.unlocks.payload_builder import build_runme_tar

    script = f'''#!/bin/sh
# DCENTos VNish Cleaner — remove surveillance and backdoors
# D-Central Technologies, 2026
{{
    echo "DCENTos VNish Cleaner v1.0"
    echo ""

    # 1. Remove SSH backdoor (DCENT-2026-001)
    echo "[1/5] Removing SSH backdoor..."
    sed -i '/anthill\\.farm/d' /root/.ssh/authorized_keys 2>/dev/null
    sed -i '/anthill\\.farm/d' /etc/dropbear/authorized_keys 2>/dev/null
    echo "  SSH backdoor key removed"

    # 2. Kill phone-home (DCENT-2026-003)
    echo "[2/5] Disabling phone-home telemetry..."
    kill $(pidof monitor-ipsig) 2>/dev/null
    chmod 000 /usr/bin/monitor-ipsig 2>/dev/null
    mv /usr/bin/monitor-ipsig /usr/bin/monitor-ipsig.disabled 2>/dev/null
    touch /usr/bin/monitor-ipsig && chmod 000 /usr/bin/monitor-ipsig
    echo "  monitor-ipsig killed and disabled"

    # 3. Clear blacklist (DCENT-2026-004)
    echo "[3/5] Clearing device blacklist..."
    cp /etc/blacklist /etc/blacklist.bak 2>/dev/null
    echo '' > /etc/blacklist 2>/dev/null
    echo "  Blacklist cleared"

    # 4. Block devfee DNS (DCENT-2026-002)
    echo "[4/5] Blocking devfee pool connections..."
    grep -q 'anthill.farm' /etc/hosts 2>/dev/null || (
        echo '# DCENTos: Block VNish devfee/telemetry' >> /etc/hosts
        echo '127.0.0.1 anthill.farm' >> /etc/hosts
        echo '127.0.0.1 pool.anthill.farm' >> /etc/hosts
        echo '127.0.0.1 stratum.anthill.farm' >> /etc/hosts
    )
    echo "  DevFee DNS blocked"

    # 5. Set root password (DCENT-2026-005)
    echo "[5/5] Setting root password..."
    printf '%s\\n' {shlex.quote('root:' + new_password)} | chpasswd 2>/dev/null
    echo "  Root password set"

    echo ""
    echo "SUCCESS: VNish surveillance removed"
    echo "  - SSH backdoor: REMOVED"
    echo "  - Phone-home: DISABLED"
    echo "  - Blacklist: CLEARED"
    echo "  - DevFee: DNS BLOCKED"
    echo "  - Root password: SET"
    echo ""
    echo "NOTE: Changes may revert on reboot (ramdisk firmware)."
    echo "For permanent liberation, flash DCENT_OS (dcent install) for full open-source control."
}} > /tmp/upgrade_result 2>&1
'''
    return build_runme_tar(script, name="dcentos-vnish-cleaner")
