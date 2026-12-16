# SPDX-License-Identifier: GPL-3.0-only
"""Prepare a signed CV session root under the service supervisor's private directory."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
from urllib.parse import urlsplit
import hashlib
import io
import os
from pathlib import Path
import shutil
import stat
import tarfile
import tempfile

from . import cv1835_release_candidate as package
from .cv1835_service_route import TrialIdentity


def _sync(directory: Path) -> None:
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private(directory: Path) -> None:
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("CV staging requires a private supervisor directory")


class PoolNeedsSetup(ValueError):
    """The old pool must be reviewed in setup before it can be used."""


class PoolSource(Enum):
    EMPTY = "empty"
    FACTORY = "factory"
    SAMPLE = "sample"
    AMBIGUOUS = "ambiguous"
    OWNER = "owner"


@dataclass(frozen=True)
class PreviousPool:
    """WP-20 adapter supplies independent provenance. Never infer ownership from a URL."""
    source: PoolSource
    url: str = ""
    worker: str = ""

    def initial_config(self, defaults: bytes) -> bytes:
        if self.source in (PoolSource.EMPTY, PoolSource.FACTORY, PoolSource.SAMPLE):
            return defaults
        if self.source == PoolSource.AMBIGUOUS:
            raise PoolNeedsSetup("confirm prior pool ownership in setup before migration")
        if self.source != PoolSource.OWNER:
            raise ValueError("unrecognized CV pool provenance")
        if not self.url.strip() or not self.worker.strip():
            return defaults
        # Only the primary SV1 endpoint and worker are elected for migration.
        # A separate operator setup handles other protocols and authenticated
        # pools. Do not import voltage, thermal, or runtime settings from stock.
        try:
            uri = urlsplit(self.url)
            port = uri.port
        except ValueError as error:
            raise PoolNeedsSetup("prior CV pool requires setup") from error
        if (uri.scheme != "stratum+tcp" or not uri.hostname or not port
                or uri.username is not None or uri.password is not None
                or uri.path not in ("", "/") or uri.query or uri.fragment
                or len(self.worker.encode()) > 256 or len(self.url.encode()) > 2048
                or any(ord(c) < 33 or ord(c) == 127 for c in self.url + self.worker)):
            raise PoolNeedsSetup("prior CV pool requires setup")
        entry = ('url = ' + json.dumps(self.url, ensure_ascii=False)
                 + '\nworker = ' + json.dumps(self.worker, ensure_ascii=False)).encode()
        # The packaged template was verified. Insert only at the pool URL,
        # and reject alternate layouts instead of silently losing migration.
        if defaults.count(b'[pool]\nurl = ""\n') != 1:
            raise ValueError("missing initial CV pool section")
        return defaults.replace(b'[pool]\nurl = ""\n', b'[pool]\n' + entry + b'\n', 1)


@dataclass(frozen=True)
class VerifiedFiles:
    payload: package.ServicePayload
    package_sha256: str
    signature: bytes

    @classmethod
    def from_archive(cls, raw: bytes, observed: TrialIdentity, channel: str, trust: bytes | None = None):
        payload = package.verify_trial_archive(raw, observed, channel, trust)
        # Verification admits exactly this canonical layout. Keep the detached
        # signature for the on-device check of the installed executable.
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            signature = archive.extractfile(package.SIGNATURE).read(64)
        return cls(payload, hashlib.sha256(raw).hexdigest(), signature)

    def _members(self):
        return {
            package.DAEMON: (self.payload.daemon, 0o755),
            package.ENTRY: (self.payload.entry, 0o755),
            package.DEFAULTS: (self.payload.defaults, 0o644),
            package.MANIFEST: (self.payload.manifest(), 0o644),
            package.SIGNATURE: (self.signature, 0o644),
        }

    def _check(self, root, members):
        _private(root)
        expected_dirs = {part for name in members for part in (root / name).parents if root in part.parents}
        visible = set(root.rglob("*"))
        if visible != expected_dirs | {root / name for name in members}:
            raise ValueError("unexpected CV service tree layout")
        for directory in expected_dirs:
            if not stat.S_ISDIR(directory.lstat().st_mode):
                raise ValueError("invalid CV service directory")
        for name, (data, mode) in members.items():
            path = root / name
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != mode
                    or info.st_nlink != 1 or info.st_size != len(data)):
                raise ValueError("invalid CV service file")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise ValueError("CV file changed before readback")
                digest = hashlib.sha256()
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                if digest.digest() != hashlib.sha256(data).digest():
                    raise ValueError("CV staged bytes differ from signed package")

    def stage(self, directory: Path) -> Path:
        """Called under ServiceTrial's lock. Publish a verified root without starting it."""
        _private(directory)
        # The only production constructor obtains this value from the archive.
        if len(self.package_sha256) != 64 or any(c not in "0123456789abcdef" for c in self.package_sha256):
            raise ValueError("invalid CV package digest")
        target = directory / self.package_sha256
        members = self._members()
        if os.path.lexists(target):
            self._check(target, members)
            return target
        temp = Path(tempfile.mkdtemp(prefix=".cv-stage-", dir=directory))
        try:
            for name, (data, mode) in members.items():
                path = temp / name
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fchmod(stream.fileno(), mode)
                    os.fsync(stream.fileno())
            self._check(temp, members)
            for path in sorted(temp.rglob("*"), key=lambda item: len(item.parts), reverse=True):
                if path.is_dir():
                    _sync(path)
            _sync(temp)
            os.rename(temp, target)
            _sync(directory)
            return target
        finally:
            if temp.exists():
                shutil.rmtree(temp)

    def seed_config(self, session_data: Path, previous: PreviousPool = PreviousPool(PoolSource.EMPTY)) -> str:
        """Seed the session volume once and report whether setup needs pool confirmation."""
        _private(session_data)
        target = session_data / "dcentrald.toml"

        def retained():
            info = target.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) & 0o077):
                raise ValueError("unexpected CV session configuration")
            return "session-config-exists"

        if os.path.lexists(target):
            return retained()
        try:
            initial = previous.initial_config(self.payload.defaults)
        except PoolNeedsSetup:
            initial = self.payload.defaults
            outcome = "confirm-pool-in-setup"
        else:
            outcome = "owner-pool-migrated" if initial != self.payload.defaults else "configure-pool"
        with tempfile.NamedTemporaryFile(dir=session_data) as temp:
            temp.write(initial)
            temp.flush()
            os.fsync(temp.fileno())
            try:
                os.link(temp.name, target)
            except FileExistsError:
                return retained()
            _sync(session_data)
        return outcome

    def save_session_pool(self, session_data: Path, url: str, worker: str) -> bytes:
        """Atomically persist an operator-configured SV1 pool for saved-pool restarts."""
        _private(session_data)
        from .cv1835_service_lifecycle import is_factory_or_sample_pool, render_session_config

        if is_factory_or_sample_pool(url, worker):
            raise PoolNeedsSetup("blank or factory-template pools cannot be activated")
        rendered = render_session_config(self.payload.defaults, url, worker)
        target = session_data / "dcentrald.toml"
        fd, tmp_name = tempfile.mkstemp(prefix=".dcentrald.toml.", dir=session_data)
        temp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(rendered)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, target)
            _sync(session_data)
        finally:
            temp.unlink(missing_ok=True)
        return rendered

    def confirm_ambiguous_pool(
        self, session_data: Path, prior: PreviousPool, *, approved: bool
    ) -> str:
        """D68: resolve an ambiguous prior pool via explicit operator confirmation."""
        _private(session_data)
        if prior.source != PoolSource.AMBIGUOUS:
            raise ValueError("confirm_ambiguous_pool applies only to ambiguous provenance")
        if not approved:
            return "ambiguous-pool-declined"
        self.save_session_pool(session_data, prior.url, prior.worker)
        return "ambiguous-pool-confirmed"
