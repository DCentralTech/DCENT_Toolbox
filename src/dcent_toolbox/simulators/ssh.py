# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Profile-backed ``transport.ssh.ssh_command`` double — the FUNCTIONAL SSH seam.

The toolbox has two SSH surfaces: the session-based installer surface (modeled by
:class:`~dcent_toolbox.simulators.mock_device.SimSSHSession`) and the module-level
functional ``ssh_command(ip, user, password, cmd) -> str | None`` used by config
backup/restore, diagnostics, hardware probes, and recovery. This is the double for
the second one.

:class:`SimSSHCommand` is an async callable matching ``ssh_command``'s contract.
It answers coherently from a :class:`DeviceProfile` — the same identity the
CGMiner/HTTP simulators serve, so a backup taken over SSH agrees with what the
device says over CGMiner — and records every command (``.commands``) for
assertions. So a functional-SSH code path can be validated fully offline::

    fake = SimSSHCommand(default_profile("am1-s9"),
                         files={"/config/cgminer.conf": CFG})
    monkeypatch.setattr(config_backup, "ssh_command", fake)
    backup = await config_backup.backup_config(miner)   # runs against the sim

Answer resolution (first match wins):
  * an explicit ``transcript`` entry (longest substring of the command),
  * ``echo OK`` → ``"OK"`` (the credential probe),
  * a heredoc write ``cat > <path> << EOF`` → ``""`` (write succeeds), or the
    chained ``&& echo <sentinel>`` token on success (success-sentinel writers),
  * a file read ``cat <path>`` → ``files[path]`` if known, else the MAC for the
    eth0 address file, else ``""`` (an absent file, like a real ``cat``),
  * ``hostname`` / ``uname`` / ``uptime`` → coherent values from the profile,
  * anything else → the profile's GATHER_STATE recon block.

``fail=True`` returns ``None`` for every command (SSH-down path).
"""

from __future__ import annotations

from typing import Optional

from dcent_toolbox.simulators.profiles import DeviceProfile


class SimSSHCommand:
    """An async ``ssh_command``-compatible callable backed by a profile."""

    def __init__(
        self,
        profile: DeviceProfile,
        *,
        files: Optional[dict] = None,
        transcript: Optional[dict] = None,
        fail: bool = False,
    ) -> None:
        self.profile = profile
        self.files = dict(files or {})
        self.transcript = dict(transcript or {})
        self.fail = fail
        self.commands: list = []

    async def __call__(
        self, ip: str, user: str, password: str, cmd: str, timeout: float = 30.0,
    ) -> Optional[str]:
        self.commands.append(cmd)
        if self.fail:
            return None
        # explicit transcript wins (longest-substring match)
        best = ""
        for key in self.transcript:
            if key in cmd and len(key) > len(best):
                best = key
        if best:
            return self.transcript[best]
        return self._answer(cmd)

    def _answer(self, cmd: str) -> str:
        stripped = cmd.strip()
        if "echo OK" in cmd:
            return "OK"
        # a heredoc write — `cat > <path> << 'EOF' ... EOF` — succeeds. If the
        # writer chains `&& echo <sentinel>` (the restore/flash success-sentinel
        # discipline), a real shell prints the sentinel to stdout on success —
        # mirror that so sentinel-gated callers (config restore) validate offline.
        if stripped.startswith("cat >"):
            marker = "&& echo "
            idx = cmd.find(marker)
            if idx != -1:
                tail = cmd[idx + len(marker):].strip()
                return tail.split()[0] if tail else ""
            return ""
        # a file read — `cat <path> ...`
        if stripped.startswith("cat "):
            for path, content in self.files.items():
                if path in cmd:
                    return content
            if "eth0/address" in cmd:
                return self.profile.mac
            return ""  # absent file, like a real `cat` of a missing path
        if stripped.startswith("hostname"):
            return self.profile.hostname
        if "uname" in cmd:
            return (
                f"Linux {self.profile.hostname} {self.profile.kernel_ver} "
                f"#1 SMP {self.profile.arch}"
            )
        if stripped.startswith("uptime"):
            return " 00:00:00 up 1:00,  load average: 0.00, 0.00, 0.00"
        # GATHER_STATE and everything else → the coherent recon block
        return self.profile.gather_stdout()
