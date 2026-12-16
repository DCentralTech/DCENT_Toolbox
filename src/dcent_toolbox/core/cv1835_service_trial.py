# SPDX-License-Identifier: GPL-3.0-only
"""Crash-resumable CV session trial over an exclusively supervised service.

The platform adapter owns before-images, staging and readback of the installed
files, the dispatch fence, and independent power observations. No target adapter
is registered until its cutoff and competing-owner exclusion are qualified.
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Protocol

from .cv1835_service_files import VerifiedFiles
from .cv1835_service_route import TrialIdentity


class TrialSupervisor(Protocol):
    def before_image(self) -> str:
        """Retain prior service and config bytes; return their manifest digest."""

    def stop_previous(self, before: str) -> None:
        """Take exclusive custody and positively verify idle before staging."""

    def stage(self, payload: VerifiedFiles, package_digest: str) -> None:
        """Stage, read back and atomically select the verified session entry."""

    def activate(self, package_digest: str) -> None:
        """Start the exact verified service while holding exclusive custody."""

    def running_digest(self) -> str:
        """Independently read the currently selected and running deployment."""

    def fence_and_confirm_off(self, package_digest: str) -> bool:
        """Acquire or recover exclusive custody before any cut. Fence both services,
        positively confirm idle for every possibly active owner, or return False.
        """

    def restore(self, before: str) -> None:
        """Restore saved bytes with dispatch and supervisor respawn still fenced."""

    def restored_digest(self) -> str:
        """Read back the restored service and config under custody."""

    def release(self, before: str) -> None:
        """Idempotently return confirmed custody for this saved deployment."""


class ServiceTrial:
    """Caller provisions a private session directory shared by all restart paths."""

    def __init__(self, directory: Path, supervisor: TrialSupervisor):
        self.directory = directory
        self.supervisor = supervisor
        self.journal = directory / "cv-service-state.json"

    @contextlib.contextmanager
    def _exclusive(self):
        import fcntl
        import stat
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("CV supervisor needs an owner-only session directory")
        fd = os.open(self.directory / "cv-service.lock", os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _write(self, state):
        stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.directory, delete=False)
        temp = Path(stream.name)
        try:
            with stream:
                json.dump(state, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, self.journal)
            fd = os.open(self.directory, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temp.unlink(missing_ok=True)

    def _read(self):
        try:
            fd = os.open(self.journal, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            raw = stream.read(2049)
        if len(raw) > 2048:
            raise ValueError("oversized CV journal")
        state = json.loads(raw)
        if (not isinstance(state, dict) or set(state) != {"phase", "before", "package"}
                or state["phase"] not in {"taking", "starting", "active", "cutting", "returning", "restored"}
                or not all(isinstance(state[key], str) and re.fullmatch("[0-9a-f]{64}", state[key])
                           for key in ("before", "package"))):
            raise ValueError("invalid CV journal")
        return state

    def _restore(self, state):
        sup = self.supervisor
        if state["phase"] == "restored":
            return "restored"
        # A crash anywhere through activation leaves possible energization
        # recorded. No activation, prior-service restart or release on retry
        # until a positive readback and checked restoration have been obtained.
        if state["phase"] != "returning":
            state["phase"] = "cutting"
            self._write(state)
            if sup.fence_and_confirm_off(state["package"]) is not True:
                raise RuntimeError("CV cutoff unconfirmed; dispatch and restart remain fenced")
            sup.restore(state["before"])
            if sup.restored_digest() != state["before"]:
                raise RuntimeError("CV before-image readback mismatch; custody retained")
            state["phase"] = "returning"
            self._write(state)
        sup.release(state["before"])
        state["phase"] = "restored"
        self._write(state)
        return "restored"

    def rollback(self):
        with self._exclusive():
            state = self._read()
            return "idle" if state is None else self._restore(state)

    def install(self, raw: bytes, observed: TrialIdentity, channel: str, trusted_public_key: bytes | None = None):
        # Only the immutable, independently expected package can enter custody.
        # This precedes even creating the per-session lock.
        files = VerifiedFiles.from_archive(raw, observed, channel, trusted_public_key)
        return self._install_verified(files, files.package_sha256)

    def _install_verified(self, payload, digest):
        with self._exclusive():
            state = self._read()
            if state is not None:
                if state["package"] != digest:
                    raise ValueError("CV session already belongs to another deployment")
                if state["phase"] == "active":
                    try:
                        if self.supervisor.running_digest() == digest:
                            return "active"
                    except Exception:
                        self._restore(state)
                        raise
                return self._restore(state)
            before = self.supervisor.before_image()
            if not re.fullmatch("[0-9a-f]{64}", before):
                raise ValueError("invalid CV before-image digest")
            state = {"phase": "taking", "package": digest, "before": before}
            self._write(state)
            try:
                self.supervisor.stop_previous(before)
                self.supervisor.stage(payload, digest)
                state["phase"] = "starting"
                self._write(state)
                self.supervisor.activate(digest)
                if self.supervisor.running_digest() != digest:
                    raise RuntimeError("CV activation readback mismatch")
                state["phase"] = "active"
                self._write(state)
                return "active"
            except Exception:
                self._restore(state)
                raise
