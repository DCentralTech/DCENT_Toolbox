# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Config backup/restore — save and restore miner configuration via SSH.

Backs up pool config, mining software config files, network settings,
and system identity before making changes to a miner.

INSTALL-06 (DCENT_OS source backup contract):
- Drop-1 and 0.11.0 Zynq startup (``S82dcentrald``) gives persistent
  ``/data/dcentrald.toml`` precedence over fallback ``/etc/dcentrald.toml``.
- Captures preserve exact UTF-8 bytes (including trailing newlines) and record
  per-file SHA-256 digests plus ``effective_config_path``.
- Empty captures, and DCENT_OS captures lacking an effective mining config
  (hostname-only / network-only), fail closed (return ``None``).
- Restore verifies per-file SHA-256 digests when present before issuing any
  SSH write and requires ``_RESTORE_OK_SENTINEL`` on every write.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from dcent_toolbox.core.miner import Miner, FirmwareType
from dcent_toolbox.core.credentials import get_credentials

try:
    from dcent_toolbox.transport.ssh import ssh_command
except ImportError:  # pragma: no cover - optional SSH transport dependency
    async def ssh_command(
        ip: str, user: str, password: str, command: str, timeout: float = 5.0
    ) -> str | None:
        return None


# Effective DCENT_OS config paths in startup precedence order (S82dcentrald).
DCENTOS_CONFIG_PRECEDENCE: tuple[str, ...] = (
    "/data/dcentrald.toml",
    "/etc/dcentrald.toml",
)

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
        "/data/dcentrald.toml",
        "/etc/dcentrald.toml",
        "/data/network/static",
        "/etc/hostname",
        "/etc/config/network",
    ],
}

VERIFICATION_LEVEL_SHA256 = "sha256_verified"
VERIFICATION_LEVEL_LEGACY = "legacy_unhashed"


def _sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _effective_dcentos_config_path(files: dict[str, str]) -> str | None:
    for candidate in DCENTOS_CONFIG_PRECEDENCE:
        if candidate in files and files[candidate].strip():
            return candidate
    return None


@dataclass
class ConfigBackup:
    """Miner configuration backup with per-file SHA-256 verification."""

    ip: str
    firmware: str
    timestamp: str
    files: dict[str, str]  # path -> exact content
    system_info: dict[str, str] | None = None
    file_sha256: dict[str, str] = field(default_factory=dict)
    effective_config_path: str | None = None
    verification_level: str = VERIFICATION_LEVEL_SHA256

    def __post_init__(self) -> None:
        if self.effective_config_path is None and self.firmware == FirmwareType.DCENTOS.value:
            self.effective_config_path = _effective_dcentos_config_path(self.files)

    def verify_integrity(self) -> bool:
        """Return True iff backup is non-empty and all recorded SHA-256 digests match."""
        if not self.files:
            return False
        if self.firmware == FirmwareType.DCENTOS.value and not _effective_dcentos_config_path(self.files):
            return False
        if not self.file_sha256:
            return self.verification_level == VERIFICATION_LEVEL_LEGACY
        if set(self.file_sha256.keys()) != set(self.files.keys()):
            return False
        for path, content in self.files.items():
            if _sha256_text(content) != self.file_sha256.get(path):
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ip": self.ip,
            "firmware": self.firmware,
            "timestamp": self.timestamp,
            "files": self.files,
            "system_info": self.system_info or {},
            "verification_level": self.verification_level,
        }
        if self.file_sha256:
            payload["file_sha256"] = dict(self.file_sha256)
        if self.effective_config_path is not None:
            payload["effective_config_path"] = self.effective_config_path
        return payload

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    def save_verified(self, destination: str | Path) -> dict[str, Any]:
        """Persist backup JSON to *destination*, re-read and verify exact SHA-256."""
        if not self.verify_integrity():
            raise ValueError("Refusing to save empty or integrity-failed config backup")
        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        encoded = (self.to_json() + "\n").encode("utf-8")
        expected_sha = hashlib.sha256(encoded).hexdigest()
        path.write_bytes(encoded)
        readback = path.read_bytes()
        if hashlib.sha256(readback).hexdigest() != expected_sha:
            raise ValueError(f"Saved config backup readback mismatch at {path}")
        reloaded = ConfigBackup.from_json(readback.decode("utf-8"))
        if not reloaded.verify_integrity():
            raise ValueError(f"Reloaded config backup failed integrity check at {path}")
        return {
            "path": str(path),
            "backup_sha256": expected_sha,
            "size_bytes": len(readback),
            "effective_config_path": reloaded.effective_config_path,
            "file_sha256": dict(reloaded.file_sha256),
            "verification_level": reloaded.verification_level,
            "verified": True,
        }

    @classmethod
    def from_json(cls, data: str) -> ConfigBackup:
        d = json.loads(data)
        raw_hashes = d.get("file_sha256")
        has_hashes = isinstance(raw_hashes, dict) and bool(raw_hashes)
        default_level = VERIFICATION_LEVEL_SHA256 if has_hashes else VERIFICATION_LEVEL_LEGACY
        return cls(
            ip=d["ip"],
            firmware=d["firmware"],
            timestamp=d["timestamp"],
            files=d["files"],
            system_info=d.get("system_info"),
            file_sha256=dict(raw_hashes) if has_hashes else {},
            effective_config_path=d.get("effective_config_path"),
            verification_level=d.get("verification_level", default_level),
        )


async def backup_config(
    miner: Miner,
    password: str | None = None,
) -> ConfigBackup | None:
    """Back up miner configuration files via SSH.

    Returns a SHA-256-verified :class:`ConfigBackup` containing captured files,
    or ``None`` if SSH access failed or capture was empty/incomplete.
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

    # Backup config files (preserving exact bytes including trailing newlines)
    paths = BACKUP_PATHS.get(miner.firmware, BACKUP_PATHS[FirmwareType.STOCK_BITMAIN])
    files: dict[str, str] = {}
    file_hashes: dict[str, str] = {}
    for path in paths:
        output = await ssh_command(miner.ip, user, pwd, f"cat {path} 2>/dev/null", timeout=5.0)
        if output is not None and output.strip():
            files[path] = output
            file_hashes[path] = _sha256_text(output)

    # INSTALL-06: empty captures and DCENT_OS captures without an effective
    # mining config (/data/dcentrald.toml or fallback /etc/dcentrald.toml)
    # MUST fail closed instead of returning an empty/hostname-only success.
    if not files:
        return None
    effective_path: str | None = None
    if miner.firmware == FirmwareType.DCENTOS:
        effective_path = _effective_dcentos_config_path(files)
        if effective_path is None:
            return None

    return ConfigBackup(
        ip=miner.ip,
        firmware=miner.firmware.value,
        timestamp=datetime.now().isoformat(),
        files=files,
        system_info=sys_info,
        file_sha256=file_hashes,
        effective_config_path=effective_path,
        verification_level=VERIFICATION_LEVEL_SHA256,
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

    Verifies recorded per-file SHA-256 digests before issuing any SSH write.
    Writes each file back to the miner via SSH and requires
    ``_RESTORE_OK_SENTINEL`` on every file.
    Returns True if all files were restored successfully.
    """
    if not miner.has_ssh:
        return False
    if not backup.files:
        return False
    if not backup.verify_integrity():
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
        # corrupting the restored (rollback) config. Strip one trailing LF so
        # the heredoc terminator newline does not duplicate it. Chain
        # `&& echo <sentinel>` and require it so a failed write is never
        # reported as a success.
        body = content[:-1] if content.endswith("\n") else content
        cmd = (
            f"cat > {path} << '{_RESTORE_HEREDOC_EOF}' && echo {_RESTORE_OK_SENTINEL}\n"
            f"{body}\n"
            f"{_RESTORE_HEREDOC_EOF}"
        )
        result = await ssh_command(miner.ip, user, pwd, cmd, timeout=10.0)
        if result is None or _RESTORE_OK_SENTINEL not in result:
            success = False

    return success
