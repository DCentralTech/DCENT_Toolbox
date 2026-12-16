# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Lane C1 (2026-10-11): the am3-s21-class rootfs-window first-install journey.

Two desk deliverables for the S21-class route
(`amlogic-s21-stock-rootfs_window_lab` / `-s21pro-`), pinned offline:

* the SYMMETRIC SKU-collision gate — an S21-class identity with an
  S19k-named package refuses with the typed ``s21-is-not-s19k`` blocker
  (mirrors the standing ``s19k-is-not-s21`` gate in
  ``core/first_install_readiness.py``);
* the desk REVERT REHEARSAL — the full probe -> backup -> write candidate
  (readback match) -> restore backup (readback match) round trip through a
  simulated SSH session, proving the revert rewrites the EXACT backed-up
  window bytes, plus the fail-closed flash-sentinel rails in both the
  write and the restore direction.

Journey record: internal development notes
README.md (pinned below). No socket, no subprocess, no device contact.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from pathlib import Path

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.unlocks import firmware_backup as fb

#: The pre-install "stock window" the fake NAND carries.
STOCK_WINDOW = b"STOCK-ROOTFS-WINDOW-BYTES".ljust(fb.AMLOGIC_ROOTFS_WINDOW_BYTES, b"\xff")
PAGE_BYTES = 2048

#: The lab candidate written by the install step.
CANDIDATE_IMAGE = b"DCENT-OS-CANDIDATE-UIMAGE" * 16  # 416 B


def _make_s21_miner() -> Miner:
    miner = Miner(ip="203.0.113.135", model="Antminer S21")
    return miner


class _WindowSSHRecorder:
    """Simulated SSH session with a mutable mtd5 rootfs window.

    Uploads are remembered by remote path. A flash command that carries the
    OK sentinel (erase+write both exited 0) rewrites the window from the
    uploaded image; every nanddump-triggered download then returns the
    CURRENT window, so a readback only matches when the flash really
    happened — the same fail-closed join the sentinel enforces on real
    hardware.
    """

    def __init__(self, *, flash_ok: bool = True, tmp_free_kb: int = 96 * 1024):
        self.commands: list[str] = []
        self.uploads: dict[str, bytes] = {}
        self.downloads: list[str] = []
        self.window = STOCK_WINDOW
        self.flash_ok = flash_ok
        self.tmp_free_kb = tmp_free_kb

    async def ssh_command(self, ip, user, pwd, cmd, timeout=300.0):
        self.commands.append(cmd)
        if cmd.startswith("df -Pk /tmp"):
            # F-05 staging preflight (plenty free in the harness).
            return (
                "Filesystem           1K-blocks      Used Available Use% Mounted on\n"
                f"/tmp                  95232      16384     {self.tmp_free_kb}  17% /tmp\n"
            )
        if "flash_erase" in cmd and fb.AMLOGIC_RECOVERY_FLAG_OFFSET_HEX in cmd:
            assert "nandwrite -p -s " in cmd and "fw_setenv firstboot 1" in cmd
            return f"{fb._AMLOGIC_ARM_OK_SENTINEL}\n"
        if "flash_erase" in cmd:
            if not self.flash_ok or fb._AMLOGIC_FLASH_OK_SENTINEL not in cmd:
                # Non-zero remote exit: the && chain never reached the echo.
                return "flash_erase: write failed\n"
            match = re.search(
                rf"nandwrite -p -s {re.escape(fb.AMLOGIC_ROOTFS_OFFSET_HEX)} "
                rf"{re.escape(fb.AMLOGIC_ROOTFS_MTD)} (\S+)",
                cmd,
            )
            if match is None:
                raise AssertionError(f"unrecognized flash command: {cmd}")
            remote = match.group(1)
            if remote not in self.uploads:
                raise AssertionError(f"flash of an unuploaded image: {remote}")
            self.window = self.uploads[remote]
            return f"erasing...\nwriting...\n{fb._AMLOGIC_FLASH_OK_SENTINEL}\n"
        if "nanddump" in cmd:
            assert "nanddump --bb=skipbad --omitoob" in cmd
            assert fb._AMLOGIC_DUMP_OK_SENTINEL in cmd
            return f"{fb._AMLOGIC_DUMP_OK_SENTINEL} {PAGE_BYTES}\n"
        if cmd.startswith("echo '=== identity ==='"):
            return "Linux amlogic 5.4\nAntminer S21\n"
        return ""

    async def ssh_upload(self, ip, user, pwd, local, remote, timeout=300.0):
        self.uploads[remote] = Path(local).read_bytes()
        return True

    async def ssh_download(self, ip, user, pwd, remote, local_path, timeout=300.0):
        self.downloads.append(remote)
        rounded = (len(self.window) + PAGE_BYTES - 1) // PAGE_BYTES * PAGE_BYTES
        Path(local_path).write_bytes(self.window.ljust(rounded, b"\xff"))
        return True

    def issued_nanddump(self) -> bool:
        return any("nanddump" in c for c in self.commands)


def _patch_ssh(monkeypatch, rec: _WindowSSHRecorder) -> None:
    async def _auth(miner, password):
        return ("root", "root")

    monkeypatch.setattr(fb, "_resolve_ssh_auth", _auth)
    monkeypatch.setattr(fb, "ssh_command", rec.ssh_command)
    monkeypatch.setattr(fb, "ssh_upload", rec.ssh_upload)
    monkeypatch.setattr(fb, "ssh_download", rec.ssh_download)


def _candidate(tmp_path: Path) -> Path:
    image = tmp_path / "candidate.uimage"
    image.write_bytes(CANDIDATE_IMAGE)
    return image


# --- the desk revert rehearsal -------------------------------------------------


def test_journey_backup_write_then_restore_round_trips_exact_bytes(
    monkeypatch, tmp_path
):
    """probe -> backup -> write candidate -> restore: the revert restores
    the EXACT pre-install window bytes, readback-verified at every step."""
    rec = _WindowSSHRecorder()
    _patch_ssh(monkeypatch, rec)
    miner = _make_s21_miner()

    # 1. probe (captures identity + storage into the artifact dir)
    probe = asyncio.run(fb.probe_amlogic_rootfs_window(miner, tmp_path))
    assert probe is not None and Path(probe["probe_path"]).is_file()

    # 2. backup the live window (the rollback net the route requires)
    backup = asyncio.run(fb.backup_amlogic_rootfs_window(miner, tmp_path))
    assert backup is not None
    backup_bytes = Path(backup["backup_path"]).read_bytes()
    assert backup_bytes == STOCK_WINDOW
    assert backup["sha256"] == hashlib.sha256(STOCK_WINDOW).hexdigest()

    # 3. write the DCENT candidate into the window, readback-verified
    write = asyncio.run(
        fb.write_amlogic_rootfs_window(miner, _candidate(tmp_path), tmp_path)
    )
    assert write is not None and write["match"] is True
    assert rec.window == CANDIDATE_IMAGE

    # 4. REVERT: restore the backup, readback must equal the original bytes
    restore = asyncio.run(fb.restore_amlogic_rootfs_window(miner, tmp_path))
    assert restore is not None and restore["match"] is True
    assert rec.window == STOCK_WINDOW
    restored_readback = Path(restore["readback_path"]).read_bytes()
    assert restored_readback == backup_bytes == STOCK_WINDOW
    assert len(rec.downloads) == len(set(rec.downloads)) == 3
    assert not set(rec.downloads).intersection(rec.uploads)
    assert rec.downloads == [re.search(r"nanddump --bb=\S+ .*?-f (\S+)", command)[1]
                             for command in rec.commands
                             if "nanddump --bb=" in command and ".uimage" in command]
    assert any("nanddump --bb=" in command and "/tmp/dcentos-amlogic-flag-rb-" in command
               for command in rec.commands)


def test_journey_failed_candidate_flash_leaves_window_and_revert_intact(
    monkeypatch, tmp_path
):
    """A failed flash sentinel stops before readback in the write direction
    AND in the restore (revert) direction; the window is untouched either
    way, so the rollback net itself never degrades."""
    rec = _WindowSSHRecorder(flash_ok=False)
    _patch_ssh(monkeypatch, rec)
    miner = _make_s21_miner()
    backup = asyncio.run(fb.backup_amlogic_rootfs_window(miner, tmp_path))
    assert backup is not None

    write = asyncio.run(
        fb.write_amlogic_rootfs_window(miner, _candidate(tmp_path), tmp_path)
    )
    assert write is None
    assert rec.window == STOCK_WINDOW
    nanddump_count = sum("nanddump" in c for c in rec.commands)
    # only the backup dump ran — no readback after the failed flash
    assert nanddump_count == 1

    restore = asyncio.run(fb.restore_amlogic_rootfs_window(miner, tmp_path))
    assert restore is None
    assert rec.window == STOCK_WINDOW
    assert sum("nanddump" in c for c in rec.commands) == 1


def test_deadline_after_window_handoff_blocks_blind_retry(monkeypatch, tmp_path):
    rec = _WindowSSHRecorder()
    _patch_ssh(monkeypatch, rec)
    miner = _make_s21_miner()
    candidate = _candidate(tmp_path)
    (tmp_path / "backup.uimage").write_bytes(STOCK_WINDOW)
    (tmp_path / "manifest.json").write_text("{}")

    async def lose_reply(ip, user, pwd, cmd, timeout=300.0):
        if "flash_erase" in cmd:
            rec.commands.append(cmd)
            rec.window = next(reversed(rec.uploads.values()))
            return None  # Remote media changed before the SSH deadline.
        return await rec.ssh_command(ip, user, pwd, cmd, timeout)

    monkeypatch.setattr(fb, "ssh_command", lose_reply)
    assert asyncio.run(fb.write_amlogic_rootfs_window(miner, candidate, tmp_path)) is None
    assert rec.window == CANDIDATE_IMAGE
    assert asyncio.run(fb.write_amlogic_rootfs_window(miner, candidate, tmp_path)) is None
    assert sum("flash_erase" in cmd for cmd in rec.commands) == 1
    assert asyncio.run(fb.restore_amlogic_rootfs_window(miner, tmp_path)) is None
    assert sum("flash_erase" in cmd for cmd in rec.commands) == 1
    state, reason = fb.inspect_amlogic_artifact_state(miner, tmp_path)
    assert state == "mismatch" and "do not retry or reboot" in reason
    assert not (tmp_path / "write_manifest.json").exists()


def test_replacing_the_backup_requires_a_new_restore_readback(monkeypatch, tmp_path):
    rec = _WindowSSHRecorder()
    _patch_ssh(monkeypatch, rec)
    miner = _make_s21_miner()

    assert asyncio.run(fb.backup_amlogic_rootfs_window(miner, tmp_path)) is not None
    assert asyncio.run(fb.restore_amlogic_rootfs_window(miner, tmp_path))["match"] is True
    assert fb.inspect_amlogic_artifact_state(miner, tmp_path)[0] == "restore_verified"

    rec.window = b"NEW STOCK BACKUP".ljust(fb.AMLOGIC_ROOTFS_WINDOW_BYTES, b"\xff")
    assert asyncio.run(fb.backup_amlogic_rootfs_window(miner, tmp_path)) is not None
    assert fb.inspect_amlogic_artifact_state(miner, tmp_path)[0] == "backup_captured"
    assert asyncio.run(fb.restore_amlogic_rootfs_window(miner, tmp_path))["match"] is True
    assert fb.inspect_amlogic_artifact_state(miner, tmp_path)[0] == "restore_verified"
    (tmp_path / "restore_readback.uimage").write_bytes(b"BAD STOCK BACKUP")
    assert fb.inspect_amlogic_artifact_state(miner, tmp_path)[0] == "backup_captured"


def test_s21_write_and_restore_need_space_for_only_one_staged_copy(monkeypatch, tmp_path):
    rec = _WindowSSHRecorder(tmp_free_kb=48 * 1024)
    _patch_ssh(monkeypatch, rec)
    miner = _make_s21_miner()
    original = b"S" * fb.AMLOGIC_ROOTFS_WINDOW_BYTES
    rec.window = original
    backup = asyncio.run(fb.backup_amlogic_rootfs_window(miner, tmp_path))
    assert backup is not None

    candidate = tmp_path / "candidate.uimage"
    candidate.write_bytes(b"C" * (28 * 1024 * 1024))
    # One copy fits, but there is no independently reserved readback space.
    assert asyncio.run(fb.write_amlogic_rootfs_window(miner, candidate, tmp_path)) is None
    assert asyncio.run(fb.restore_amlogic_rootfs_window(miner, tmp_path)) is None
    assert rec.window == original
    assert not any("flash_erase" in cmd for cmd in rec.commands)
    rec.tmp_free_kb = 96 * 1024
    written = asyncio.run(fb.write_amlogic_rootfs_window(miner, candidate, tmp_path))
    assert written is not None and written["match"] is True
    restored = asyncio.run(fb.restore_amlogic_rootfs_window(miner, tmp_path))
    assert restored is not None and restored["match"] is True
    assert rec.window == original
    flash_commands = [
        cmd for cmd in rec.commands
        if "flash_erase" in cmd and fb.AMLOGIC_ROOTFS_OFFSET_HEX in cmd
    ]
    assert len(flash_commands) == 2
    for command in flash_commands:
        program = re.search(
            rf"nandwrite -p -s {re.escape(fb.AMLOGIC_ROOTFS_OFFSET_HEX)} "
            rf"{re.escape(fb.AMLOGIC_ROOTFS_MTD)} (\S+)",
            command,
        )
        assert program and f"dcent_amlogic_window_capacity && rm -f {program[1]} && echo " in command
        assert "dd if=" not in command

# --- the symmetric SKU-collision gate -------------------------------------------


def test_s21_identity_refuses_s19k_package_name():
    from dcent_toolbox.core.artifact_fetch import (
        ArtifactFetchPlan,
        ArtifactInspectResult,
        ArtifactStage,
        FETCH_STATUS_NOT_NEEDED,
        INSPECT_STATUS_OK,
    )
    from dcent_toolbox.core.artifact_locator import ArtifactLocateResult
    from dcent_toolbox.core.device_capabilities import (
        build_capability_profile,
        observations_from_mapping,
    )
    from dcent_toolbox.core.first_install_readiness import (
        READINESS_BLOCKED,
        plan_first_install_readiness,
    )

    obs = observations_from_mapping(
        {
            "ip": "203.0.113.135",
            "model": "Antminer S21",
            "board_family": "amlogic",
            "firmware": "stock",
        }
    )
    profile = build_capability_profile(obs)
    locate = ArtifactLocateResult(
        status="found",
        board_target="am3-s21",
        board_family="amlogic",
        expected_filenames=("dcentos-sysupgrade-am3-s19kpro.tar",),
        search_roots=(),
        matches=(
            {
                "path": "dcentos-sysupgrade-am3-s19kpro.tar",
                "filename": "dcentos-sysupgrade-am3-s19kpro.tar",
            },
        ),
    )
    inspect = ArtifactInspectResult(
        present=True,
        inspected=True,
        inspect_ok=True,
        status=INSPECT_STATUS_OK,
        path="dcentos-sysupgrade-am3-s19kpro.tar",
        signature_status="pin_hash_verified",
    )
    fetch = ArtifactFetchPlan(
        status=FETCH_STATUS_NOT_NEEDED,
        expected_filename="dcentos-sysupgrade-am3-s19kpro.tar",
        expected_sha256="",
        url=None,
        url_status="not_applicable",
        reason="local",
        next_action="dcent install --plan",
    )
    plan = plan_first_install_readiness(
        obs,
        profile=profile,
        artifact=ArtifactStage(locate=locate, inspect=inspect, fetch=fetch),
    )
    assert plan.status == READINESS_BLOCKED
    assert plan.ready_for_plan is False
    assert "s21-is-not-s19k" in plan.blockers
    assert "not S19k Pro" in plan.reason
    assert plan.write_allowed is False
    assert plan.execution_allowed is False
    payload = plan.to_dict()
    assert payload["write_allowed"] is False
    assert payload["execution_allowed"] is False


# --- the journey record is retained ---------------------------------------------


def test_c1_s21_journey_record_is_retained_and_pins_the_flip_criteria():
    record = (
        Path(__file__).resolve().parents[1]
        / "docs"
        / "dev"
        / "2026-10-11-c1-am3-s21-rootfs-window-first-install"
        / "README.md"
    )
    assert record.is_file(), record
    text = record.read_text(encoding="utf-8")
    assert "amlogic-s21-stock-rootfs_window_lab" in text
    assert "s21-is-not-s19k" in text
    assert "first_install_supported` stays false" in text
    assert "witnessed boot + rollback" in text
