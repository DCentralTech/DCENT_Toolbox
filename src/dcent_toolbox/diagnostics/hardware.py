# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SSH-based hardware diagnostics probes."""

from __future__ import annotations

from dataclasses import dataclass, field

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.utils.logging import log


# Diagnostic commands to run on a miner
DIAG_COMMANDS: dict[str, str] = {
    "system": "uname -a",
    "uptime": "uptime",
    "memory": "free -m 2>/dev/null || cat /proc/meminfo | head -3",
    "nand": "cat /proc/mtd",
    "mounts": "mount | head -8",
    "processes": "ps w | grep -i 'miner\\|bm\\|cg\\|dash\\|bosm' | grep -v grep",
    "network": "ifconfig eth0 2>/dev/null | head -3",
    "i2c_devices": "ls /dev/i2c-* 2>/dev/null",
    "kernel_modules": "lsmod 2>/dev/null || cat /proc/modules 2>/dev/null | head -10",
    "temperatures": "cat /sys/class/hwmon/*/temp*_input 2>/dev/null || echo 'N/A'",
    "fan_speed": "cat /sys/class/hwmon/*/fan*_input 2>/dev/null || echo 'N/A'",
    "listening_ports": "netstat -tlnp 2>/dev/null | grep LISTEN || ss -tlnp 2>/dev/null | grep LISTEN",
    "disk_usage": "df -h 2>/dev/null | head -5",
    "dmesg_errors": "dmesg 2>/dev/null | grep -i 'error\\|fail\\|panic' | tail -10",
}


@dataclass
class DiagResult:
    """Single diagnostic check result."""
    name: str
    command: str
    output: str = ""
    success: bool = True


@dataclass
class DiagReport:
    """Full hardware diagnostic report."""
    miner: Miner
    results: list[DiagResult] = field(default_factory=list)
    ssh_user: str = ""
    # Intentionally no ssh_password field: the working credential is used as a
    # local in run_diagnostics() and never stored on the result, so it can't
    # leak via to_dict() / save_report_json() / a logged or dumped report.

    @property
    def passed(self) -> bool:
        return all(r.success for r in self.results)

    def to_dict(self) -> dict:
        return {
            "ip": self.miner.ip,
            "model": self.miner.model,
            "firmware": self.miner.firmware.value,
            "results": [
                {
                    "name": r.name,
                    "command": r.command,
                    "output": r.output,
                    "success": r.success,
                }
                for r in self.results
            ],
        }


async def run_diagnostics(
    miner: Miner,
    password: str | None = None,
    commands: dict[str, str] | None = None,
) -> DiagReport:
    """Run hardware diagnostics on a miner via SSH.

    Returns a DiagReport with results for each diagnostic command.
    """
    report = DiagReport(miner=miner)

    if not miner.has_ssh:
        log.warning(f"{miner.ip}: SSH port 22 not available")
        return report

    # Find working credentials
    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None

    for u, p in creds:
        result = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if result and "OK" in result:
            user, pwd = u, p
            break

    if not user:
        log.warning(f"{miner.ip}: Could not authenticate via SSH")
        return report

    report.ssh_user = user

    # Run diagnostic commands (pwd stays a local — never stored on the report)
    diag_cmds = commands or DIAG_COMMANDS
    for name, cmd in diag_cmds.items():
        output = await ssh_command(miner.ip, user, pwd, cmd, timeout=10.0)
        report.results.append(DiagResult(
            name=name,
            command=cmd,
            output=output.strip() if output else "",
            success=output is not None,
        ))

    return report
