# SPDX-License-Identifier: GPL-3.0-only
"""Read the reviewed companion-script closure before any child can execute.

An environment-selected checkout locates bytes; it never supplies their trust.
Execution uses a private snapshot of the verified bytes, including sourced
helpers, so a later replacement in that checkout cannot change the child.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile

from dcent_toolbox.core.recovery_interface_registry import (
    EXTERNAL_RECOVERY_SCRIPT_BINDINGS,
)


class RecoveryScriptSourceError(ValueError):
    """The selected checkout does not contain the reviewed script closure."""


@dataclass(frozen=True)
class PinnedRecoveryScript:
    relative_script: str
    files: tuple[tuple[str, bytes], ...]


def _regular_bytes(path: Path) -> bytes:
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode)
            or getattr(before, "st_file_attributes", 0) & 0x400
            or not 0 < before.st_size <= 1024 * 1024):
        raise RecoveryScriptSourceError("script must be a bounded regular file")
    with path.open("rb") as handle:
        opened = os.fstat(handle.fileno())
        data = handle.read(1024 * 1024 + 1)
        after = os.fstat(handle.fileno())
    current = path.lstat()
    identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
    if not identity(before) == identity(opened) == identity(after) == identity(current):
        raise RecoveryScriptSourceError("script changed while being read")
    if len(data) != before.st_size:
        raise RecoveryScriptSourceError("script read was incomplete")
    return data


def read_pinned_recovery_script(root: Path, relative_script: str) -> PinnedRecoveryScript:
    """Read one exact registered script and every independently pinned helper."""
    prefix = "projects/dcentos/"
    source_name = prefix + relative_script
    bindings = [item for item in EXTERNAL_RECOVERY_SCRIPT_BINDINGS
                if item.script_path == source_name]
    if len(bindings) != 1:
        raise RecoveryScriptSourceError("unregistered recovery script")
    root = Path(root)
    if root.is_symlink() or not root.is_dir() or getattr(root.lstat(), "st_file_attributes", 0) & 0x400:
        raise RecoveryScriptSourceError("source checkout must be a real directory")
    root = root.resolve(strict=True)
    files = []
    for name, expected in bindings[0].source_sha256s:
        if not name.startswith(prefix):
            raise RecoveryScriptSourceError("script dependency is outside DCENT_OS")
        relative = PurePosixPath(name[len(prefix):])
        if relative.is_absolute() or any(part in (".", "..") for part in relative.parts):
            raise RecoveryScriptSourceError("unsafe script dependency path")
        path = root.joinpath(*relative.parts)
        for parent in path.parents:
            if parent == root:
                break
            if parent.is_symlink() or getattr(parent.lstat(), "st_file_attributes", 0) & 0x400:
                raise RecoveryScriptSourceError("linked script dependency directory")
        if not path.resolve(strict=True).is_relative_to(root):
            raise RecoveryScriptSourceError("script dependency escaped checkout")
        data = _regular_bytes(path)
        if hashlib.sha256(data).hexdigest() != expected:
            raise RecoveryScriptSourceError(f"reviewed SHA-256 differs: {relative}")
        files.append((relative.as_posix(), data))
    if relative_script not in {name for name, _ in files}:
        raise RecoveryScriptSourceError("script itself is missing from dependency pins")
    return PinnedRecoveryScript(relative_script, tuple(files))


@contextmanager
def materialize_pinned_recovery_script(root: Path, relative_script: str):
    """Yield a private ordinary-file snapshot; clean it up when the child exits."""
    source = read_pinned_recovery_script(root, relative_script)
    with tempfile.TemporaryDirectory(prefix="dcent-recovery-script-") as directory:
        snapshot = Path(directory)
        for name, data in source.files:
            path = snapshot / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            if path.read_bytes() != data:
                raise RecoveryScriptSourceError("private script snapshot readback failed")
            path.chmod(0o500)
        yield snapshot / source.relative_script
