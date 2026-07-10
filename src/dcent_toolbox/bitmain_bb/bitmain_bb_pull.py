# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Read-only stock backup manifest for Bitmain BB units."""

from __future__ import annotations

from dataclasses import dataclass

from .common import CommandPlan, shell_quote


@dataclass(frozen=True)
class BackupItem:
    remote_path: str
    local_name: str
    reason: str
    required: bool = False
    content_export_allowed: bool = False


def stock_backup_manifest() -> tuple[BackupItem, ...]:
    return (
        BackupItem("/usr/sbin/daemons", "usr_sbin_daemons", "stock CGI daemon"),
        BackupItem("/usr/sbin/daemonc", "usr_sbin_daemonc", "stock CGI client"),
        BackupItem("/usr/bin/monitor-ipsig", "usr_bin_monitor-ipsig", "IP reporter"),
        BackupItem("/usr/bin/monitor-recobtn", "usr_bin_monitor-recobtn", "recovery button helper"),
        BackupItem("/usr/bin/update-daemon", "usr_bin_update-daemon", "stock update daemon"),
        BackupItem("/usr/bin/updateporc.sh", "usr_bin_updateporc.sh", "stock update procedure"),
        BackupItem("/etc/init.d/S65monitor-ipsig", "etc_init.d_S65monitor-ipsig", "stock init"),
        BackupItem("/etc/init.d/S67update-daemon", "etc_init.d_S67update-daemon", "stock init"),
        BackupItem(
            "/etc/bitmain.pub",
            "etc_bitmain.pub",
            "stock public key",
            content_export_allowed=True,
        ),
        BackupItem("/config", "config", "stock config directory"),
    )


def build_read_only_pull_plan() -> CommandPlan:
    commands = [
        "uname -a",
        "cat /proc/cpuinfo",
        "find /lib/modules -name uart_trans.ko -type f -print",
        "ps w | grep -E 'daemons|daemonc|monitor-ipsig|update-daemon' | grep -v grep || true",
    ]
    for item in stock_backup_manifest():
        if item.remote_path == "/config":
            commands.append("find /config -maxdepth 2 -type f -print 2>/dev/null || true")
            continue
        if not item.content_export_allowed:
            quoted = shell_quote(item.remote_path)
            commands.append(
                f"[ -e {quoted} ] && "
                f"{{ ls -l {quoted}; sha256sum {quoted} 2>/dev/null || true; }} || true"
            )
            continue
        commands.append(
            f"[ -r {shell_quote(item.remote_path)} ] && base64 {shell_quote(item.remote_path)} || true"
        )
    return CommandPlan(
        name="bitmain-bb-read-only-pull",
        commands=tuple(commands),
        notes=(
            "Read-only stock evidence capture.",
            "Use exec-channel base64 output because stock dropbear may lack SFTP.",
        ),
    )
