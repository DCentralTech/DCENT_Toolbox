# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Config backup/restore — save and restore miner configuration via SSH.

Backs up pool config, mining software config files, network settings,
and system identity before making changes to a miner.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime

from dcent_toolbox.core.miner import Miner, FirmwareType
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.core.credentials import get_credentials


# Config files to back up per firmware type
BACKUP_PATHS: dict[FirmwareType, list[str]] = {
    FirmwareType.STOCK_BITMAIN: [
        "/config/bmminer.conf",
        "/config/cgminer.conf",
        "/config/network.conf",
        "/config/hostname",
        "/etc/default/dropbear",
    ],
    FirmwareType.BRAIINSOS: [
        "/etc/bosminer.toml",
        "/etc/hostname",
        "/etc/config/network",
    ],
    FirmwareType.VNISH: [
        "/config/cgminer.conf",
        "/config/bmminer.conf",
        "/config/network.conf",
        "/config/hostname",
        "/vnish/config.json",
    ],
    FirmwareType.DCENTOS: [
        "/etc/dcentrald.toml",
        "/etc/hostname",
        "/etc/config/network",
    ],
}


@dataclass
class ConfigBackup:
    """Miner configuration backup."""
    ip: str
    firmware: str
    timestamp: str
    files: dict[str, str]  # path -> content
    system_info: dict[str, str] | None = None

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "firmware": self.firmware,
            "timestamp": self.timestamp,
            "files": self.files,
            "system_info": self.system_info or {},
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_json(cls, data: str) -> ConfigBackup:
        d = json.loads(data)
        return cls(
            ip=d["ip"],
            firmware=d["firmware"],
            timestamp=d["timestamp"],
            files=d["files"],
            system_info=d.get("system_info"),
        )


async def backup_config(
    miner: Miner,
    password: str | None = None,
) -> ConfigBackup | None:
    """Back up miner configuration files via SSH.

    Returns a ConfigBackup object containing all config file contents,
    or None if SSH access failed.
    """
    if not miner.has_ssh:
        return None

    # Find working credentials
    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        result = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if result and "OK" in result:
            user, pwd = u, p
            break
    if not user:
        return None

    # Get system info
    sys_info = {}
    info_cmds = {
        "hostname": "hostname 2>/dev/null",
        "mac": "cat /sys/class/net/eth0/address 2>/dev/null",
        "uname": "uname -a",
        "uptime": "uptime",
    }
    for key, cmd in info_cmds.items():
        output = await ssh_command(miner.ip, user, pwd, cmd, timeout=5.0)
        if output:
            sys_info[key] = output.strip()

    # Backup config files
    paths = BACKUP_PATHS.get(miner.firmware, BACKUP_PATHS[FirmwareType.STOCK_BITMAIN])
    files = {}
    for path in paths:
        output = await ssh_command(miner.ip, user, pwd, f"cat {path} 2>/dev/null", timeout=5.0)
        if output is not None and output.strip():
            files[path] = output

    return ConfigBackup(
        ip=miner.ip,
        firmware=miner.firmware.value,
        timestamp=datetime.now().isoformat(),
        files=files,
        system_info=sys_info,
    )


# Restore-write success sentinel. `ssh_command` (-> _paramiko_exec) returns
# decoded stdout and does NOT inspect recv_exit_status(); a SUCCESSFUL `cat >`
# write also yields empty stdout — so a FAILED write (read-only mount, missing
# dir, non-root user) is indistinguishable from success on stdout alone.
# Chaining `&& echo <sentinel>` makes the shell announce success only when the
# write returned 0; the caller requires the sentinel before treating a file as
# restored. Mirrors firmware_backup._AMLOGIC_FLASH_OK_SENTINEL.
_RESTORE_OK_SENTINEL = "DCENT_RESTORE_OK"
# Long, content-unique heredoc delimiter — a config line equal to a short
# delimiter (the old "DCENT_EOF") would terminate the write early.
_RESTORE_HEREDOC_EOF = "DCENT_RESTORE_EOF_9f3c1d"


async def restore_config(
    miner: Miner,
    backup: ConfigBackup,
    password: str | None = None,
) -> bool:
    """Restore config files from a backup.

    Writes each file back to the miner via SSH.
    Returns True if all files were restored successfully.
    """
    if not miner.has_ssh:
        return False

    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        result = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if result and "OK" in result:
            user, pwd = u, p
            break
    if not user:
        return False

    success = True
    for path, content in backup.files.items():
        # Write the file back verbatim through a QUOTED heredoc: the quoted
        # delimiter already suppresses all shell expansion, so the content must
        # NOT be single-quote-escaped — a prior escape mangled every apostrophe
        # into the literal 4-char sequence '\'' inside the heredoc, silently
        # corrupting the restored (rollback) config. Chain `&& echo <sentinel>`
        # and require it so a failed write is never reported as a success.
        cmd = (
            f"cat > {path} << '{_RESTORE_HEREDOC_EOF}' && echo {_RESTORE_OK_SENTINEL}\n"
            f"{content}\n"
            f"{_RESTORE_HEREDOC_EOF}"
        )
        result = await ssh_command(miner.ip, user, pwd, cmd, timeout=10.0)
        if result is None or _RESTORE_OK_SENTINEL not in result:
            success = False

    return success
