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

import pytest

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.unlocks import firmware_backup as fb


def _make_miner() -> Miner:
    return Miner(ip="203.0.113.25", model="S19j Pro")


def test_t21_all_amlogic_window_operations_refuse_before_auth_or_io(monkeypatch, tmp_path):
    miner = Miner(ip="203.0.113.26", model="Antminer T21 (190T)")
    miner.platform.board_target = "unknown"
    calls: list[str] = []

    async def forbidden_auth(*args, **kwargs):
        calls.append("auth")
        raise AssertionError("T21 must refuse before authentication or target I/O")

    monkeypatch.setattr(fb, "_resolve_ssh_auth", forbidden_auth)

    operations = (
        fb.probe_amlogic_rootfs_window(miner, tmp_path),
        fb.backup_amlogic_rootfs_window(miner, tmp_path),
        fb.readback_amlogic_rootfs_window(miner, tmp_path / "candidate", tmp_path),
        fb.restore_amlogic_rootfs_window(miner, tmp_path),
        fb.write_amlogic_rootfs_window(miner, tmp_path / "candidate", tmp_path),
    )
    assert [asyncio.run(operation) for operation in operations] == [None] * 5
    assert calls == []
    assert list(tmp_path.iterdir()) == []
    state, guidance = fb.inspect_amlogic_artifact_state(miner, tmp_path)
    assert state == "mismatch"
    assert "T21 Amlogic rootfs-window access is policy-denied" in guidance
    assert fb._amlogic_identity(miner)["board_target"] == "amlogic-t21"


class _SSHRecorder:
    """Records issued commands and scripts canned responses for the ssh layer."""

    def __init__(self, flash_response, *, dump_ok=True, dump_response=None, readback_from=None,
                 tmp_free_kb=204800, tmp_df_raw=True):
        self.commands: list[str] = []
        self.uploads: list[str] = []
        self.downloads: list[str] = []
        self._flash_response = flash_response
        self._dump_ok = dump_ok
        self._dump_response = dump_response
        self._readback_from = readback_from
        self._tmp_free_kb = tmp_free_kb
        self._tmp_df_raw = tmp_df_raw

    async def ssh_command(self, ip, user, pwd, cmd, timeout=300.0):
        self.commands.append(cmd)
        if cmd.startswith("df -Pk /tmp"):
            # F-05 staging probe: answer with a shaped df report (or an
            # empty/unparseable one when tmp_df_raw is False).
            if not self._tmp_df_raw:
                return ""
            return (
                "Filesystem           1K-blocks      Used Available Use% Mounted on\n"
                f"/tmp                  262144      57344     {self._tmp_free_kb}  22% /tmp\n"
            )
        if "flash_erase" in cmd and fb.AMLOGIC_RECOVERY_FLAG_OFFSET_HEX in cmd:
            assert "nandwrite -p -s " in cmd and "fw_setenv firstboot 1" in cmd
            return f"{fb._AMLOGIC_ARM_OK_SENTINEL}\n"
        if "flash_erase" in cmd:
            assert "nandwrite -p -s " in cmd
            return self._flash_response
        if "nanddump" in cmd:
            if self._dump_response is not None:
                return self._dump_response
            if self._dump_ok and fb._AMLOGIC_DUMP_OK_SENTINEL in cmd:
                return f"{fb._AMLOGIC_DUMP_OK_SENTINEL} 2048\n"
            return None
        return ""  # rm cleanup, etc.

    async def ssh_upload(self, ip, user, pwd, local, remote, timeout=300.0):
        self.uploads.append(remote)
        return True

    async def ssh_download(self, ip, user, pwd, remote, local_path, timeout=300.0):
        self.downloads.append(remote)
        # Mirror the source bytes into the readback so the SHA gate can match.
        if self._readback_from is not None:
            payload = Path(self._readback_from).read_bytes()
            Path(local_path).write_bytes(payload.ljust((len(payload) + 2047) // 2048 * 2048, b"\xff"))
        else:
            Path(local_path).write_bytes(b"")
        return True

    def issued_nanddump(self) -> bool:
        return any("nanddump" in c for c in self.commands)

    def issued_upload(self) -> bool:
        return bool(self.uploads)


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
    assert not (artifact_dir / "restore_manifest.json").exists()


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


@pytest.mark.parametrize("operation", ["backup", "readback", "write", "restore"])
def test_dump_without_completion_preserves_existing_local_evidence(monkeypatch, tmp_path, operation):
    miner = _make_miner()
    payload = b"PREVIOUS ROOTFS WINDOW"
    candidate = tmp_path / "candidate.uimage"
    candidate.write_bytes(payload)
    last_backup = tmp_path / "backup.uimage"
    last_backup.write_bytes(payload)
    last_manifest = tmp_path / "manifest.json"
    last_manifest.write_text('{"previous":true}', encoding="utf-8")
    readback_names = ("readback.uimage", "write_readback.uimage", "restore_readback.uimage")
    for name in readback_names:
        (tmp_path / name).write_bytes(payload)
    rec = _SSHRecorder(
        flash_response=f"{fb._AMLOGIC_FLASH_OK_SENTINEL}\n",
        dump_response="nanddump exited without completing the requested dump\n",
        readback_from=candidate,
    )
    _patch_ssh(monkeypatch, rec)
    calls = {
        "backup": lambda: fb.backup_amlogic_rootfs_window(miner, tmp_path),
        "readback": lambda: fb.readback_amlogic_rootfs_window(miner, candidate, tmp_path),
        "write": lambda: fb.write_amlogic_rootfs_window(miner, candidate, tmp_path),
        "restore": lambda: fb.restore_amlogic_rootfs_window(miner, tmp_path),
    }
    assert asyncio.run(calls[operation]()) is None
    assert rec.issued_nanddump()
    assert rec.downloads == []
    assert last_backup.read_bytes() == payload
    assert all((tmp_path / name).read_bytes() == payload for name in readback_names)
    assert last_manifest.read_text() == '{"previous":true}'
    assert not (tmp_path / "write_manifest.json").exists()
    assert not (tmp_path / "restore_manifest.json").exists()


def test_completed_dump_needs_a_fresh_download_before_local_replacement(monkeypatch, tmp_path):
    miner = _make_miner()
    candidate = tmp_path / "candidate.uimage"
    candidate.write_bytes(b"CANDIDATE")
    readback = tmp_path / "readback.uimage"
    readback.write_bytes(b"CANDIDATE")
    rec = _SSHRecorder(flash_response="")
    _patch_ssh(monkeypatch, rec)

    async def incomplete_download(ip, user, pwd, remote, local, timeout):
        assert local != readback and not local.exists()
        return True

    monkeypatch.setattr(fb, "ssh_download", incomplete_download)
    assert asyncio.run(fb.readback_amlogic_rootfs_window(miner, candidate, tmp_path)) is None
    assert readback.read_bytes() == b"CANDIDATE"


def test_write_readback_keeps_the_digest_from_before_upload(monkeypatch, tmp_path):
    image = tmp_path / "candidate.uimage"
    image.write_bytes(b"ORIGINAL")
    (tmp_path / "backup.uimage").write_bytes(b"BACKUP")
    (tmp_path / "manifest.json").write_text("{}", encoding="utf-8")
    rec = _SSHRecorder(flash_response=f"{fb._AMLOGIC_FLASH_OK_SENTINEL}\n")
    _patch_ssh(monkeypatch, rec)

    async def different_download(ip, user, pwd, remote, local, timeout):
        image.write_bytes(b"CHANGED!")
        local.write_bytes(b"CHANGED!".ljust(2048, b"\xff"))
        return True

    monkeypatch.setattr(fb, "ssh_download", different_download)
    result = asyncio.run(fb.write_amlogic_rootfs_window(_make_miner(), image, tmp_path))
    assert result is not None and result["match"] is False


def test_write_readback_rejects_an_incorrect_erased_page_tail(monkeypatch, tmp_path):
    image = tmp_path / "candidate.uimage"
    payload = b"CANDIDATE"
    image.write_bytes(payload)
    (tmp_path / "backup.uimage").write_bytes(b"BACKUP")
    (tmp_path / "manifest.json").write_text("{}", encoding="utf-8")
    readback = tmp_path / "write_readback.uimage"
    readback.write_bytes(b"prior readback")
    rec = _SSHRecorder(flash_response=f"{fb._AMLOGIC_FLASH_OK_SENTINEL}\n")
    _patch_ssh(monkeypatch, rec)

    async def corrupted_tail(ip, user, pwd, remote, local, timeout):
        local.write_bytes(payload.ljust(2048, b"\x00"))
        return True

    monkeypatch.setattr(fb, "ssh_download", corrupted_tail)
    assert asyncio.run(fb.write_amlogic_rootfs_window(_make_miner(), image, tmp_path)) is None
    assert readback.read_bytes() == b"prior readback"


# --- F-05: /tmp staging preflight (adversarial campaign 2026-11-03) ------------


def test_f05_write_refuses_when_tmp_cannot_hold_candidate(monkeypatch, tmp_path):
    """Insufficient space for a single payload stops the write before upload."""
    artifact_dir = tmp_path
    (artifact_dir / "backup.uimage").write_bytes(b"PRIOR-BACKUP")
    (artifact_dir / "manifest.json").write_text(json.dumps({"ok": True}), encoding="utf-8")
    image = tmp_path / "candidate.uimage"
    image.write_bytes(b"C" * (5 * 1024 * 1024))
    rec = _SSHRecorder(
        flash_response=f"{fb._AMLOGIC_FLASH_OK_SENTINEL}\n",
        tmp_free_kb=4096,
    )
    _patch_ssh(monkeypatch, rec)

    result = asyncio.run(fb.write_amlogic_rootfs_window(_make_miner(), image, artifact_dir))

    assert result is None
    # Refused before any destructive op: no upload, no erase, no dump.
    assert not rec.issued_upload()
    assert not any("flash_erase" in c for c in rec.commands)
    assert not rec.issued_nanddump()
    # The df probe itself ran (exactly once, before everything else).
    assert sum(1 for c in rec.commands if c.startswith("df -Pk /tmp")) == 1


def test_f05_write_fails_closed_when_tmp_probe_unreadable(monkeypatch, tmp_path):
    artifact_dir = tmp_path
    (artifact_dir / "backup.uimage").write_bytes(b"PRIOR-BACKUP")
    (artifact_dir / "manifest.json").write_text(json.dumps({"ok": True}), encoding="utf-8")
    image = tmp_path / "candidate.uimage"
    image.write_bytes(b"CANDIDATE")
    rec = _SSHRecorder(
        flash_response=f"{fb._AMLOGIC_FLASH_OK_SENTINEL}\n",
        tmp_df_raw=False,
    )
    _patch_ssh(monkeypatch, rec)

    result = asyncio.run(fb.write_amlogic_rootfs_window(_make_miner(), image, artifact_dir))

    assert result is None
    assert not rec.issued_upload()
    assert not rec.issued_nanddump()


def test_f05_restore_refuses_when_tmp_cannot_hold_backup(monkeypatch, tmp_path):
    artifact_dir = tmp_path
    backup = artifact_dir / "backup.uimage"
    backup.write_bytes(b"R" * (8 * 1024 * 1024))
    rec = _SSHRecorder(
        flash_response=f"{fb._AMLOGIC_FLASH_OK_SENTINEL}\n",
        tmp_free_kb=6144,
        readback_from=backup,
    )
    _patch_ssh(monkeypatch, rec)

    result = asyncio.run(fb.restore_amlogic_rootfs_window(_make_miner(), artifact_dir))

    assert result is None
    assert not rec.issued_upload()
    assert not any("flash_erase" in c for c in rec.commands)
    assert not rec.issued_nanddump()
