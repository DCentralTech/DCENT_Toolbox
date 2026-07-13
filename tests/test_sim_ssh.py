# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Functional-SSH simulator double + offline config backup/restore round-trip.

Proves the FUNCTIONAL ssh_command path (config backup/restore, diagnostics,
recovery) runs fully offline against a profile-coherent device — the recovery
lifecycle validated with no hardware.
"""

from __future__ import annotations

import asyncio

from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.simulators import SimSSHCommand, default_profile


def _run(coro):
    return asyncio.run(coro)


_PROFILE = default_profile("am1-s9")


# ── the double's contract ───────────────────────────────────────────────────
def test_echo_ok_probe():
    fake = SimSSHCommand(_PROFILE)
    assert _run(fake("1.2.3.4", "root", "root", "echo OK")) == "OK"


def test_known_file_read_returns_content():
    fake = SimSSHCommand(_PROFILE, files={"/config/cgminer.conf": "CFG-BYTES"})
    assert _run(fake("ip", "u", "p", "cat /config/cgminer.conf 2>/dev/null")) == "CFG-BYTES"


def test_unknown_file_read_is_empty_like_real_cat():
    fake = SimSSHCommand(_PROFILE)
    assert _run(fake("ip", "u", "p", "cat /config/nope.conf 2>/dev/null")) == ""


def test_recon_answers_are_profile_coherent():
    fake = SimSSHCommand(_PROFILE)
    assert _run(fake("ip", "u", "p", "hostname 2>/dev/null")) == _PROFILE.hostname
    assert _run(fake("ip", "u", "p", "cat /sys/class/net/eth0/address")) == _PROFILE.mac
    assert _PROFILE.kernel_ver in _run(fake("ip", "u", "p", "uname -a"))


def test_heredoc_write_succeeds():
    fake = SimSSHCommand(_PROFILE)
    out = _run(fake("ip", "u", "p", "cat > /config/x.conf << 'DCENT_EOF'\ndata\nDCENT_EOF"))
    assert out == ""  # not None → restore treats it as success


def test_gather_fallback_for_unknown_command():
    fake = SimSSHCommand(_PROFILE)
    out = _run(fake("ip", "u", "p", "some-gather-state-command"))
    assert "GATHER_DONE" in out and f"MODEL={_PROFILE.model}" in out


def test_transcript_override_wins():
    fake = SimSSHCommand(_PROFILE, transcript={"special": "custom-answer"})
    assert _run(fake("ip", "u", "p", "run special now")) == "custom-answer"


def test_fail_returns_none_for_everything():
    fake = SimSSHCommand(_PROFILE, fail=True)
    assert _run(fake("ip", "u", "p", "echo OK")) is None
    assert _run(fake("ip", "u", "p", "cat /config/cgminer.conf")) is None


def test_records_commands():
    fake = SimSSHCommand(_PROFILE)
    _run(fake("ip", "u", "p", "echo OK"))
    _run(fake("ip", "u", "p", "hostname"))
    assert fake.commands == ["echo OK", "hostname"]


# ── offline config backup + restore round-trip (the recovery path) ──────────
def _ssh_miner(firmware=FirmwareType.STOCK_BITMAIN):
    miner = Miner(ip="127.0.0.1", firmware=firmware)
    miner.ports_open = [22]  # has_ssh == 22 in ports_open
    return miner


def test_backup_config_offline_against_sim(monkeypatch):
    from dcent_toolbox.exploits import config_backup as cb

    cfg = '{"pools":[{"url":"stratum+tcp://p:3333","user":"w","pass":"x"}]}'
    fake = SimSSHCommand(_PROFILE, files={
        "/config/cgminer.conf": cfg,
        "/config/hostname": _PROFILE.hostname,
    })
    monkeypatch.setattr(cb, "ssh_command", fake)

    backup = _run(cb.backup_config(_ssh_miner()))
    assert backup is not None
    assert backup.files["/config/cgminer.conf"] == cfg
    # system info is coherent with the CGMiner/HTTP identity of the same device
    assert backup.system_info["hostname"] == _PROFILE.hostname
    assert backup.system_info["mac"] == _PROFILE.mac
    # a config path with no content on the device is simply omitted
    assert "/config/network.conf" not in backup.files


def test_restore_config_offline_against_sim(monkeypatch):
    from dcent_toolbox.exploits import config_backup as cb

    cfg = '{"pools":[{"url":"stratum+tcp://p:3333","user":"w","pass":"x"}]}'
    fake = SimSSHCommand(_PROFILE, files={"/config/cgminer.conf": cfg})
    monkeypatch.setattr(cb, "ssh_command", fake)

    backup = _run(cb.backup_config(_ssh_miner()))
    ok = _run(cb.restore_config(_ssh_miner(), backup))
    assert ok is True
    # a heredoc write for the backed-up path was actually issued
    assert any(
        c.strip().startswith("cat >") and "/config/cgminer.conf" in c
        for c in fake.commands
    )


def test_backup_returns_none_when_ssh_down(monkeypatch):
    from dcent_toolbox.exploits import config_backup as cb

    fake = SimSSHCommand(_PROFILE, fail=True)
    monkeypatch.setattr(cb, "ssh_command", fake)
    # SSH port open but every command fails (auth/transport down) → no creds → None
    assert _run(cb.backup_config(_ssh_miner())) is None


def test_backup_skipped_when_no_ssh_port():
    from dcent_toolbox.exploits import config_backup as cb

    miner = Miner(ip="127.0.0.1", firmware=FirmwareType.STOCK_BITMAIN)  # no port 22
    assert _run(cb.backup_config(miner)) is None


def test_restore_config_preserves_single_quotes_verbatim(monkeypatch):
    """A config value containing a single quote must round-trip byte-for-byte
    through restore. Regression: a prior shell escape mangled every ``'`` into
    the literal 4-char sequence ``'\\''`` inside the QUOTED heredoc (which does
    no quote removal), silently corrupting the restored rollback config."""
    from dcent_toolbox.exploits import config_backup as cb

    cfg = "# Bob's rig\nuser = 'worker'\n"
    fake = SimSSHCommand(_PROFILE, files={"/config/cgminer.conf": cfg})
    monkeypatch.setattr(cb, "ssh_command", fake)

    backup = _run(cb.backup_config(_ssh_miner()))
    ok = _run(cb.restore_config(_ssh_miner(), backup))
    assert ok is True

    write = next(
        c for c in fake.commands
        if c.strip().startswith("cat >") and "/config/cgminer.conf" in c
    )
    # verbatim content is present, and the mangled quote-escape is NOT
    assert "# Bob's rig" in write
    assert "user = 'worker'" in write
    assert "'\\''" not in write


def test_restore_config_fails_closed_when_write_silently_fails(monkeypatch):
    """A failed ``cat >`` write emits to stderr and yields EMPTY stdout
    (ssh_command surfaces stdout only, not the remote exit status), so restore
    must fail closed via the success sentinel — never report a false success at
    rollback time."""
    from dcent_toolbox.exploits import config_backup as cb

    class _WriteFailsSSH:
        def __init__(self) -> None:
            self.commands: list = []

        async def __call__(self, ip, user, password, cmd, timeout=30.0):
            self.commands.append(cmd)
            if cmd.strip() == "echo OK":
                return "OK"  # credential probe succeeds
            return ""  # a failed write: stderr carries the error, stdout empty

    fake = _WriteFailsSSH()
    monkeypatch.setattr(cb, "ssh_command", fake)

    backup = cb.ConfigBackup(
        ip="127.0.0.1",
        firmware=FirmwareType.STOCK_BITMAIN.value,
        timestamp="t",
        files={"/config/cgminer.conf": "data"},
        system_info={},
    )
    ok = _run(cb.restore_config(_ssh_miner(), backup))
    assert ok is False
