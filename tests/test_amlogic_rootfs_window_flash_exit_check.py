# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Regression pin: the Amlogic rootfs-window flash must fail closed on a non-zero
remote exit (INST-RST-1).

`ssh_command` -> `_paramiko_exec` returns decoded stdout and never inspects
`recv_exit_status()`, so a failed `flash_erase`/`nandwrite` returns a (possibly
empty) string, not None. Both rootfs-window flash paths therefore require an
explicit OK sentinel — only echoed when the erase+write chain returned 0 —
before they proceed to the readback. These tests fail against the old bare
`if result is None:` guard (which would march on to nanddump after a failed
erase) and pass with the sentinel gate.

This is the operator-gated, NON-beta-gating Amlogic (am3-aml) lab route — the
public-beta gate is S9-XIL + S19j Pro-XIL only — but the destructive erase/write
deserves a precise, early failure signal regardless.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.exploits import firmware_backup as fb


def _make_miner() -> Miner:
    return Miner(ip="10.0.0.25", model="S19j Pro")


class _SSHRecorder:
    """Records issued commands and scripts canned responses for the ssh layer."""

    def __init__(self, flash_response, *, dump_ok=True, readback_from=None):
        self.commands: list[str] = []
        self._flash_response = flash_response
        self._dump_ok = dump_ok
        self._readback_from = readback_from

    async def ssh_command(self, ip, user, pwd, cmd, timeout=300.0):
        self.commands.append(cmd)
        if "flash_erase" in cmd:
            return self._flash_response
        if "nanddump" in cmd:
            return "" if self._dump_ok else None
        return ""  # rm cleanup, etc.

    async def ssh_upload(self, ip, user, pwd, local, remote, timeout=300.0):
        return True

    async def ssh_download(self, ip, user, pwd, remote, local_path, timeout=300.0):
        # Mirror the source bytes into the readback so the SHA gate can match.
        if self._readback_from is not None:
            Path(local_path).write_bytes(Path(self._readback_from).read_bytes())
        else:
            Path(local_path).write_bytes(b"")
        return True

    def issued_nanddump(self) -> bool:
        return any("nanddump" in c for c in self.commands)


def _patch_ssh(monkeypatch, rec: _SSHRecorder) -> None:
    async def _auth(miner, password):
        return ("root", "root")

    monkeypatch.setattr(fb, "_resolve_ssh_auth", _auth)
    monkeypatch.setattr(fb, "ssh_command", rec.ssh_command)
    monkeypatch.setattr(fb, "ssh_upload", rec.ssh_upload)
    monkeypatch.setattr(fb, "ssh_download", rec.ssh_download)


# --- restore_amlogic_rootfs_window ------------------------------------------

def test_restore_fails_closed_when_flash_omits_ok_sentinel(monkeypatch, tmp_path):
    artifact_dir = tmp_path
    (artifact_dir / "backup.uimage").write_bytes(b"ROOTFS-BACKUP-PAYLOAD")
    # Non-zero remote exit: flash_erase/nandwrite printed something, but the &&
    # chain never reached `echo <sentinel>`.
    rec = _SSHRecorder(flash_response="flash_erase: write failed\n")
    _patch_ssh(monkeypatch, rec)

    result = asyncio.run(fb.restore_amlogic_rootfs_window(_make_miner(), artifact_dir))

    assert result is None
    # The destructive readback/verify must NOT run after a failed flash.
    assert not rec.issued_nanddump()


def test_restore_proceeds_when_flash_reports_ok_sentinel(monkeypatch, tmp_path):
    artifact_dir = tmp_path
    backup = artifact_dir / "backup.uimage"
    backup.write_bytes(b"ROOTFS-BACKUP-PAYLOAD")
    rec = _SSHRecorder(
        flash_response=f"erasing...\nwriting...\n{fb._AMLOGIC_FLASH_OK_SENTINEL}\n",
        readback_from=backup,
    )
    _patch_ssh(monkeypatch, rec)

    result = asyncio.run(fb.restore_amlogic_rootfs_window(_make_miner(), artifact_dir))

    assert result is not None
    assert result["match"] is True
    assert rec.issued_nanddump()


# --- write_amlogic_rootfs_window --------------------------------------------

def test_write_fails_closed_when_flash_omits_ok_sentinel(monkeypatch, tmp_path):
    artifact_dir = tmp_path
    (artifact_dir / "backup.uimage").write_bytes(b"PRIOR-BACKUP")
    (artifact_dir / "manifest.json").write_text(json.dumps({"ok": True}), encoding="utf-8")
    image = tmp_path / "candidate.uimage"
    image.write_bytes(b"CANDIDATE-IMAGE-PAYLOAD")
    rec = _SSHRecorder(flash_response="nandwrite: I/O error\n")
    _patch_ssh(monkeypatch, rec)

    result = asyncio.run(fb.write_amlogic_rootfs_window(_make_miner(), image, artifact_dir))

    assert result is None
    assert not rec.issued_nanddump()


def test_write_proceeds_when_flash_reports_ok_sentinel(monkeypatch, tmp_path):
    artifact_dir = tmp_path
    (artifact_dir / "backup.uimage").write_bytes(b"PRIOR-BACKUP")
    (artifact_dir / "manifest.json").write_text(json.dumps({"ok": True}), encoding="utf-8")
    image = tmp_path / "candidate.uimage"
    image.write_bytes(b"CANDIDATE-IMAGE-PAYLOAD")
    rec = _SSHRecorder(
        flash_response=f"ok\n{fb._AMLOGIC_FLASH_OK_SENTINEL}\n",
        readback_from=image,
    )
    _patch_ssh(monkeypatch, rec)

    result = asyncio.run(fb.write_amlogic_rootfs_window(_make_miner(), image, artifact_dir))

    assert result is not None
    assert result["match"] is True
    assert rec.issued_nanddump()
