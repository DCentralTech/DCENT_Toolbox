# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Cross-platform raw SD-card writer used by `dcent sdcard write`.

This module is a Python port of the Windows raw-write logic in
`dcentos/scripts/write_am3_bb_sd_physical_windows.ps1` with a
shared pinned-handle streaming path on Windows, Linux, and macOS. It exists so DCENT_Toolbox can
finish the SD-first install story without forcing the operator to
bail to Rufus / Etcher / `FLASH_BB_SD_AS_ADMIN.cmd`.

Safety rails (do not relax without operator opt-in):

* The writer refuses to touch a device whose total size is > 256 GB
  unless the caller passes ``yes=True`` (likely an OS / data disk).
* The writer refuses outright to write to a device that currently
  mounts the OS root partition. There is no override flag for this;
  a `--yes` flag is not enough to nuke `/` or `C:`.
* The writer writes in chunked binary IO with progress callbacks so
  the caller can render a progress bar without blocking the event
  loop.
* A raw image is opened once as a non-symlinked, single-link regular file.
  A signed Classic ZIP supplies its authenticated image to a private temporary
  file. The writer hashes and copies through the admitted handle in both cases.
* The destination is safety-probed twice and its best-available identity
  is bound to the one handle used for write and readback.
* A failed flush or filesystem/device sync refuses the result, including
  when readback verification was explicitly disabled.
* Cancellation waits for the current copy or readback worker to finish before
  closing its handles or restoring a Windows disk online. A thread performing
  raw I/O cannot be stopped by cancelling its asyncio waiter.
* When ``verify=True`` (default), EVERY image byte is read back through
  the pinned destination handle after syncing, and its SHA256 must match
  the admitted source. Bytes beyond the image on a larger card are excluded.

`WriteResult` is the single return shape; ``errors`` is a list of
human-readable strings (empty on clean success), and ``sha256_match``
is ``None`` when ``verify=False`` was requested.
"""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import os
import platform as platform_module
import random
import re
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import BinaryIO, Callable, Optional

from .sdcard_devices import DeviceDiscoveryError, DeviceSelectionError, SdcardDevice, inspect_sdcard_device


# ----------------------------------------------------------------------
# Public types
# ----------------------------------------------------------------------


# A progress callback receives (bytes_written_so_far, total_bytes).
ProgressCallback = Callable[[int, int], None]


@dataclass
class WriteResult:
    """Outcome of a `write_sdcard()` call.

    `sha256_match` is None when verify was skipped, True/False otherwise.
    `bytes_written` is the count of bytes actually pushed to the device
    (== source image size on clean success).
    `manifest` is a dict suitable for `json.dumps` — the caller may
    drop it next to the image as a write log.
    `sha256_readback` is the standard SHA256 of the whole image readback.
    `sha256_readback_sample` remains its compatibility alias for new writes;
    legacy results without `sha256_readback` retain their sample-only scope.
    """

    success: bool
    bytes_written: int
    sha256_match: Optional[bool]
    duration_s: float
    platform: str
    device: str
    image_path: str
    sha256_source: Optional[str] = None
    sha256_readback_sample: Optional[str] = None
    errors: list[str] = field(default_factory=list)
    dry_run: bool = False
    plan: Optional[dict] = None
    sha256_readback: Optional[str] = None
    verification_scope: str = "not_performed"
    source_release: Optional[dict] = None
    destination_check: Optional[dict] = None
    stock_preflight: Optional[dict] = None

    def to_dict(self) -> dict:
        result = asdict(self)
        if self.source_release is None:
            result.pop("source_release")
        if self.destination_check is None:
            result.pop("destination_check")
        if self.stock_preflight is None:
            result.pop("stock_preflight")
        return result

    @property
    def manifest(self) -> dict:
        """JSON-serialisable summary; safe to write next to the image."""
        return {
            "device": self.device,
            "image_path": self.image_path,
            "platform": self.platform,
            "bytes_written": self.bytes_written,
            "duration_s": round(self.duration_s, 3),
            "sha256_source": self.sha256_source,
            "sha256_readback": self.sha256_readback,
            "verification_scope": self.verification_scope,
            # Retained for consumers of old manifests. New writer results
            # contain the full-image digest in both fields, not a sample hash.
            "sha256_readback_sample": self.sha256_readback_sample,
            "sha256_match": self.sha256_match,
            "success": self.success,
            "dry_run": self.dry_run,
            "errors": list(self.errors),
            **({"source_release": self.source_release} if self.source_release is not None else {}),
            **({"destination_check": self.destination_check} if self.destination_check is not None else {}),
            **({"stock_preflight": self.stock_preflight} if self.stock_preflight is not None else {}),
        }


def full_image_readback_verified(result: object) -> bool:
    """Recognize a completed full-image proof without upgrading legacy results."""

    digest = getattr(result, "sha256_readback", None)
    return (
        getattr(result, "success", False) is True
        and getattr(result, "sha256_match", None) is True
        and getattr(result, "verification_scope", None) == "full_image_sha256"
        and isinstance(digest, str)
        and re.fullmatch(r"[0-9a-f]{64}", digest) is not None
        and digest == getattr(result, "sha256_source", None)
    )


# ----------------------------------------------------------------------
# Heuristics + platform detection
# ----------------------------------------------------------------------


OVERSIZED_DEVICE_BYTES = 256 * 1024 * 1024 * 1024  # 256 GB hard line
DEFAULT_CHUNK_SIZE_BYTES = 4 * 1024 * 1024         # 4 MiB
VERIFY_SAMPLE_CHUNK_BYTES = 4 * 1024 * 1024        # 4 MiB per sample
VERIFY_MIDDLE_SAMPLES = 3                          # 3 random middles
MAX_ANALYSIS_SIDECAR_BYTES = 1024 * 1024


@dataclass(frozen=True)
class _DestinationIdentity:
    """Best-effort identity captured before a destructive device open."""

    st_dev: int
    st_ino: int
    st_rdev: int
    file_type: int


class _RawCopyError(IOError):
    """Copy failure carrying the exact count already sent to the device."""

    def __init__(self, message: str, bytes_written: int, *,
                 verification_scope: str = "not_performed",
                 readback_sha256: Optional[str] = None,
                 io_notes: Optional[list[str]] = None) -> None:
        super().__init__(message)
        self.bytes_written = bytes_written
        self.verification_scope = verification_scope
        self.readback_sha256 = readback_sha256
        # Windows appends the cleanup outcome after a copy/readback failure.
        self.io_notes = io_notes if io_notes is not None else []


def _write_failure(error: Exception, bytes_written: int, notes: list[str],
                   readback_started: bool, readback_sha256: Optional[str]) -> _RawCopyError:
    """Carry measured progress through later verification/cleanup failures."""
    return _RawCopyError(
        str(error), bytes_written or getattr(error, "bytes_written", 0),
        verification_scope=("full_image_sha256" if readback_sha256 is not None else
                            "full_image_sha256_incomplete" if readback_started else "not_performed"),
        readback_sha256=readback_sha256, io_notes=notes,
    )


def _stat_identity(value: os.stat_result) -> _DestinationIdentity:
    return _DestinationIdentity(
        st_dev=value.st_dev,
        st_ino=value.st_ino,
        st_rdev=getattr(value, "st_rdev", 0),
        file_type=stat.S_IFMT(value.st_mode),
    )


def _capture_destination_identity(device: str) -> Optional[_DestinationIdentity]:
    """Capture the current destination target without rejecting stable symlinks.

    Linux ``/dev/disk/by-id`` paths are intentionally supported: ``stat`` follows
    the link and the opened target is compared with that resolved identity. Raw
    Windows device paths commonly cannot be inspected with ``os.stat``; their
    disk number, size, and OS-disk status are re-probed immediately before open.
    """

    try:
        return _stat_identity(os.stat(device, follow_symlinks=True))
    except OSError:
        return None


def _open_source_image(img_path: Path) -> tuple[BinaryIO, os.stat_result]:
    """Open and pin one safe regular-file source handle.

    The final path component must not be a symlink and the file must not have
    multiple hard links. The lstat/open/fstat identity comparison closes the
    pathname replacement window on platforms that expose stable inode values.
    All later hashing and copying is performed through the returned handle.
    """

    try:
        path_stat = os.lstat(img_path)
    except FileNotFoundError as exc:
        raise ValueError(f"image file not found: {img_path}") from exc
    except OSError as exc:
        raise ValueError(f"image file could not be inspected: {img_path}: {exc}") from exc

    if stat.S_ISLNK(path_stat.st_mode):
        raise ValueError(f"image source must not be a symlink: {img_path}")
    if not stat.S_ISREG(path_stat.st_mode):
        raise ValueError(f"image source is not a regular file: {img_path}")
    if path_stat.st_nlink > 1:
        raise ValueError(
            f"image source has {path_stat.st_nlink} hard links; refusing a mutable alias: "
            f"{img_path}"
        )

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(img_path, flags)
    except OSError as exc:
        raise ValueError(f"image source could not be opened safely: {img_path}: {exc}") from exc

    try:
        opened_stat = os.fstat(fd)
        if not stat.S_ISREG(opened_stat.st_mode):
            raise ValueError(f"opened image source is not a regular file: {img_path}")
        if opened_stat.st_nlink > 1:
            raise ValueError(
                f"opened image source has {opened_stat.st_nlink} hard links; "
                f"refusing a mutable alias: {img_path}"
            )
        path_identity = _stat_identity(path_stat)
        opened_identity = _stat_identity(opened_stat)
        if path_identity != opened_identity:
            raise ValueError(f"image source identity changed while opening: {img_path}")
        return os.fdopen(fd, "rb", buffering=0), opened_stat
    except Exception:
        os.close(fd)
        raise


def _hash_open_file(handle: BinaryIO, chunk_size: int = 4 * 1024 * 1024) -> str:
    """Hash a pinned file handle and rewind it for its next consumer."""

    digest = hashlib.sha256()
    handle.seek(0)
    while True:
        chunk = handle.read(chunk_size)
        if not chunk:
            break
        digest.update(chunk)
    handle.seek(0)
    return digest.hexdigest()


def _open_classic_zip(path: Path) -> tuple[BinaryIO, os.stat_result, dict]:
    from .amlogic_native_sd import IMAGE, PURPOSE, TARGET, read_classic_zip

    try:
        files, identity, archive = read_classic_zip(path)
    except (ValueError, OSError) as error:
        raise ValueError(f"Classic release validation failed: {error}") from error
    release = {"board_target": TARGET, "purpose": PURPOSE, "version": identity["version"],
               "manifest_sha256": identity["manifest_sha256"], "image": identity["image"],
               "archive": archive, "physical_boot_witnessed": False}
    image = files[IMAGE]
    handle = tempfile.TemporaryFile(mode="w+b")
    try:
        if handle.write(image) != len(image):
            raise OSError("short write staging the authenticated Classic card")
        handle.flush()
        return handle, os.fstat(handle.fileno()), release
    except BaseException:
        handle.close()
        raise


def _analysis_artifact_refusal(img_path: Path) -> Optional[str]:
    """Refuse quarantined local-analysis artifacts before probing a device."""

    sidecar = Path(f"{img_path}.analysis.json")
    if not sidecar.exists() and not sidecar.is_symlink():
        return None
    if sidecar.is_symlink() or not sidecar.is_file():
        return f"analysis policy sidecar is unsafe: {sidecar}"
    try:
        with sidecar.open("rb") as handle:
            raw = handle.read(MAX_ANALYSIS_SIDECAR_BYTES + 1)
        if len(raw) > MAX_ANALYSIS_SIDECAR_BYTES:
            return f"analysis policy sidecar exceeds safety limit: {sidecar}"
        document = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return f"analysis policy sidecar is unreadable or invalid: {exc}"
    schema = document.get("schema") if isinstance(document, dict) else None
    return (
        "image is a quarantined local-analysis artifact "
        f"({schema or 'unknown schema'}); removable-media writes are not authorized"
    )


def detect_platform(override: Optional[str] = None) -> str:
    """Return one of {"windows", "linux", "macos"}.

    ``override`` may be ``"auto"`` (or None) for autodetection, or one
    of the three concrete platform names.
    """
    if override and override != "auto":
        if override not in ("windows", "linux", "macos"):
            raise ValueError(f"Unknown platform override: {override}")
        return override
    sys_name = platform_module.system().lower()
    if sys_name.startswith("win"):
        return "windows"
    if sys_name == "darwin":
        return "macos"
    return "linux"


# ----------------------------------------------------------------------
# Device probes (size + OS-disk detection)
# ----------------------------------------------------------------------


def _probe_device_windows(device: str) -> tuple[int, bool, int]:
    r"""(size_bytes, is_os_disk, disk_number) for ``\\.\PhysicalDriveN``.

    Falls back to ``(0, False, -1)`` when WMIC / PowerShell isn't
    available so tests can still run on a non-Windows host.
    """
    disk_num = _parse_physical_drive_number(device)
    if disk_num is None:
        return 0, False, -1
    try:
        ps_cmd = (
            f"$ErrorActionPreference='Stop'; "
            f"$d = Get-Disk -Number {disk_num}; "
            f"Write-Output \"$($d.Size)|$($d.IsSystem)|$($d.IsBoot)\""
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            check=False, capture_output=True, text=True, timeout=20,
        )
        if proc.returncode == 0 and "|" in proc.stdout:
            parts = proc.stdout.strip().splitlines()[-1].split("|")
            size = int(parts[0])
            is_system = parts[1].strip().lower() == "true"
            is_boot = parts[2].strip().lower() == "true"
            return size, (is_system or is_boot), disk_num
    except (OSError, subprocess.TimeoutExpired, ValueError):
        pass
    return 0, False, disk_num


def _parse_physical_drive_number(device: str) -> Optional[int]:
    r"""Extract N from ``\\.\PhysicalDriveN`` (case insensitive)."""
    lower = device.replace("/", "\\").lower()
    marker = "physicaldrive"
    idx = lower.find(marker)
    if idx < 0:
        return None
    tail = lower[idx + len(marker):]
    digits = ""
    for ch in tail:
        if ch.isdigit():
            digits += ch
        else:
            break
    if not digits:
        return None
    try:
        return int(digits)
    except ValueError:
        return None


def _unix_device_is_root(device: str, source: str) -> bool:
    """Match a resolved disk or any of its recognized root partitions.

    Exact grammar preserves whole disk numbers instead of stripping them.
    Unknown families keep the prior conservative prefix fallback. This is not
    a physical ancestry resolver for APFS containers, LVM, or device-mapper.
    """
    selected = os.path.realpath(device)
    mounted = os.path.realpath(source)
    if selected == mounted:
        return True
    selected_name = os.path.basename(selected)
    mounted_name = os.path.basename(mounted)

    def disk_key(name: str) -> Optional[str]:
        # macOS raw and buffered nodes name the same disk/partition.
        if re.fullmatch(r"rdisk[0-9]+(?:s[0-9]+)*", name):
            name = name[1:]
        for expression in (
            r"((?:sd|vd|xvd)[a-z]+)(?:[0-9]+)?",
            r"(mmcblk[0-9]+)(?:p[0-9]+)?",
            r"(nvme[0-9]+n[0-9]+)(?:p[0-9]+)?",
            r"(disk[0-9]+)(?:s[0-9]+)*",
        ):
            match = re.fullmatch(expression, name)
            if match:
                return match.group(1)
        return None

    selected_disk, mounted_disk = disk_key(selected_name), disk_key(mounted_name)
    if selected_disk is not None and mounted_disk is not None:
        return selected_disk == mounted_disk
    # Preserve previous refusals for unknown md/loop/custom names; no inferred
    # physical parent is introduced for their unresolved topology.
    base = selected_name.rstrip("0123456789")
    return mounted_name.startswith(base)


def _probe_device_unix(device: str) -> tuple[int, bool]:
    """(size_bytes, is_os_disk) for a Unix device path like /dev/sdX.

    OS-disk detection: if any partition of the device is currently
    mounted on ``/`` (Linux) or ``/`` (macOS), the device is considered
    an OS disk.
    """
    size = 0
    try:
        # block-device size via lseek
        with open(device, "rb") as fh:
            size = fh.seek(0, os.SEEK_END)
    except OSError:
        size = 0

    is_os = False
    try:
        with open("/proc/mounts", "r", encoding="utf-8") as mounts:
            for line in mounts:
                parts = line.split()
                if len(parts) < 2:
                    continue
                src, mnt = parts[0], parts[1]
                if mnt == "/" and _unix_device_is_root(device, src):
                    is_os = True
                    break
    except OSError:
        # macOS / non-Linux: fall back to `df /`
        try:
            proc = subprocess.run(
                ["df", "/"], check=False, capture_output=True, text=True, timeout=5,
            )
            if proc.returncode == 0:
                last = proc.stdout.strip().splitlines()[-1]
                src = last.split()[0] if last else ""
                if _unix_device_is_root(device, src):
                    is_os = True
        except (OSError, subprocess.TimeoutExpired):
            pass
    return size, is_os


def probe_device(device: str, platform: str) -> tuple[int, bool]:
    """Return (size_bytes, is_os_disk) regardless of platform.

    Returns ``(0, False)`` if probing isn't possible (e.g. running tests
    on a different OS than the device targets). The caller is responsible
    for handling the size==0 case (it should be a flag to skip the
    oversized-device gate).
    """
    if platform == "windows":
        size, is_os, _ = _probe_device_windows(device)
        return size, is_os
    return _probe_device_unix(device)


# ----------------------------------------------------------------------
# Hashing helpers
# ----------------------------------------------------------------------


def _hash_image_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def _discover_expected_sha256(img_path: Path) -> Optional[tuple[str, str]]:
    """Look for a ``<img>.sha256`` trusted-hash sidecar next to the image.

    This is the CE-159 pre-write trust anchor. It is intentionally
    additive and fail-closed:

    * Sidecar ABSENT -> return ``None``. The caller keeps byte-identical
      old behavior (no pre-write hash gate at all).
    * Sidecar PRESENT and parseable -> return ``(hex_lower, source_label)``
      where the reference is either a bare 64-hex line OR the first token
      of a ``sha256sum``-style line (``<hex>  <name>`` / ``<hex> *<name>``).
    * Sidecar PRESENT but unparseable (unreadable, empty, or no valid
      64-hex token on any line) -> return the sentinel
      ``("", "<img>.sha256 sidecar (unparseable)")``. The caller MUST
      treat an empty expected-hash-from-a-present-sidecar as a HARD
      REFUSAL: a broken pin must never silently write.
    """
    sidecar = img_path.with_name(img_path.name + ".sha256")
    if not sidecar.is_file():
        return None
    label = f"{sidecar.name} sidecar"
    try:
        text = sidecar.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ("", f"{label} (unparseable)")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Accept a bare 64-hex line or the leading hash token of a
        # sha256sum-format line ("<hex>  <name>" or "<hex> *<name>").
        token = line.split()[0]
        candidate = token.lower()
        if len(candidate) == 64 and all(c in "0123456789abcdef" for c in candidate):
            return (candidate, label)
    return ("", f"{label} (unparseable)")


def _sample_offsets(image_size: int, sample_chunk: int) -> list[int]:
    """Return a deterministic-ish list of sample offsets.

    Always includes 0 and last-chunk; up to ``VERIFY_MIDDLE_SAMPLES``
    pseudo-random middles. We seed the RNG with the file size so the
    same image always probes the same offsets — keeps re-tests stable
    without sacrificing real coverage.
    """
    offsets: list[int] = [0]
    if image_size > sample_chunk:
        # Include the final partially filled chunk as well as aligned images.
        # Subtracting a whole chunk after floor division skipped the tail of
        # unaligned images, so a corrupt final byte could pass readback.
        last_offset = ((image_size - 1) // sample_chunk) * sample_chunk
        if last_offset > 0:
            offsets.append(last_offset)
    if image_size > sample_chunk * 5:
        rng = random.Random(image_size)
        middles = set()
        attempts = 0
        while len(middles) < VERIFY_MIDDLE_SAMPLES and attempts < VERIFY_MIDDLE_SAMPLES * 4:
            attempts += 1
            n_chunks = image_size // sample_chunk
            idx = rng.randint(1, max(1, n_chunks - 2))
            off = idx * sample_chunk
            if off not in offsets and off not in middles:
                middles.add(off)
        offsets.extend(sorted(middles))
    return sorted(set(offsets))


def _hash_sample_at_offsets(path: Path, offsets: list[int], sample_chunk: int) -> str:
    h = hashlib.sha256()
    image_size = path.stat().st_size if path.is_file() else None
    with open(path, "rb") as fh:
        for off in offsets:
            fh.seek(off)
            remaining = sample_chunk
            if image_size is not None:
                remaining = min(remaining, max(0, image_size - off))
            if remaining <= 0:
                continue
            buf = fh.read(remaining)
            if not buf:
                continue
            h.update(off.to_bytes(8, "little"))
            h.update(buf)
    return h.hexdigest()


def _hash_sample_at_offsets_handle(
    handle: BinaryIO,
    image_size: int,
    offsets: list[int],
    sample_chunk: int,
) -> str:
    """Hash samples from an already-pinned source or destination handle."""

    digest = hashlib.sha256()
    for offset in offsets:
        remaining = min(sample_chunk, max(0, image_size - offset))
        if remaining <= 0:
            continue
        handle.seek(offset)
        chunk = handle.read(remaining)
        if len(chunk) != remaining:
            raise IOError(
                f"short sample read at offset {offset}: got {len(chunk)} of "
                f"{remaining} bytes"
            )
        digest.update(offset.to_bytes(8, "little"))
        digest.update(chunk)
    return digest.hexdigest()


def _hash_image_extent(device: BinaryIO, image_size: int, chunk_size: int) -> str:
    """Hash exactly the image extent from an already open handle.

    Do not stop at the first short read: raw I/O may legally return less than
    requested. EOF before the image end is a failed readback. The destination
    can be larger than the image, so hashing to device EOF would be incorrect.
    """

    digest = hashlib.sha256()
    remaining = image_size
    device.seek(0)
    while remaining:
        block = device.read(min(chunk_size, remaining))
        if not block:
            raise OSError(f"unexpected EOF with {remaining} image bytes unread")
        digest.update(block)
        remaining -= len(block)
    return digest.hexdigest()


def _hash_written_image(destination: BinaryIO, image_size: int, chunk_size: int) -> str:
    try:
        return _hash_image_extent(destination, image_size, chunk_size)
    except OSError as exc:
        raise _RawCopyError(
            f"post-write full-image readback failed: {exc}; do not boot this media",
            image_size,
        ) from exc


def _prepare_readback_cache(destination: BinaryIO, image_size: int, platform: str) -> str:
    """Attempt supported cache eviction after sync; never infer physical retention.

    Linux may satisfy same-handle reads from its block-device page cache.
    DONTNEED asks it to discard the synced range before the full readback.
    This is advisory and unavailable on some hosts; successful fsync remains
    mandatory on every platform, regardless of advice support.
    """

    advice = getattr(os, "POSIX_FADV_DONTNEED", None)
    advise = getattr(os, "posix_fadvise", None)
    if platform == "linux" and sys.platform.startswith("linux") and advice is not None and advise:
        try:
            advise(destination.fileno(), 0, image_size, advice)
        except OSError as exc:
            return f"readback cache eviction unavailable: {exc} (advisory only)"
        return "readback: POSIX_FADV_DONTNEED requested for the synced image extent (advisory only)"
    return "readback: fsync completed; cache eviction advice unavailable on this platform"


def _hash_sample_at_offsets_raw_device(
    device_path: str, image_path: Path, offsets: list[int], sample_chunk: int,
) -> str:
    """Read the same offsets from the raw device, hashed the same way.

    On Windows the device path is ``\\\\.\\PhysicalDriveN``; the file
    is opened in binary read mode and seek() works on the raw device
    via the FileStream API exposed by Python's built-in `open`.
    """
    h = hashlib.sha256()
    image_size = image_path.stat().st_size if image_path.is_file() else None
    with open(device_path, "rb") as fh:
        for off in offsets:
            fh.seek(off)
            remaining = sample_chunk
            if image_size is not None:
                remaining = min(remaining, max(0, image_size - off))
            if remaining <= 0:
                continue
            buf = fh.read(remaining)
            if not buf:
                continue
            h.update(off.to_bytes(8, "little"))
            h.update(buf)
    return h.hexdigest()


# ----------------------------------------------------------------------
# Windows raw write
# ----------------------------------------------------------------------


def _windows_disk_offline(disk_number: int, offline: bool) -> tuple[bool, str]:
    """Take a disk offline (or online) via diskpart.

    Returns ``(success, log)`` — log is the diskpart stdout/stderr.
    """
    state = "offline" if offline else "online"
    script = f"select disk {disk_number}\n{state} disk\nexit\n"
    try:
        proc = subprocess.run(
            ["diskpart"],
            input=script, check=False, capture_output=True, text=True, timeout=60,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0:
            return False, out
        return True, out
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def _windows_dismount_volumes(disk_number: int) -> list[str]:
    """Best-effort: dismount any volumes hosted on the target disk.

    Returns a list of human-readable log lines (empty on best-effort
    skips). We never raise here — dismount failure is a warning, the
    diskpart `offline disk` is the load-bearing step.
    """
    notes: list[str] = []
    try:
        # Enumerate partitions w/ drive letters
        ps_cmd = (
            f"$ErrorActionPreference='Continue';"
            f"Get-Partition -DiskNumber {disk_number} | "
            f"Where-Object DriveLetter | "
            f"Select-Object -ExpandProperty DriveLetter"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            check=False, capture_output=True, text=True, timeout=10,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            letters = [s.strip() for s in proc.stdout.strip().splitlines() if s.strip()]
            for ltr in letters:
                # fsutil volume dismount (best-effort)
                try:
                    sub = subprocess.run(
                        ["fsutil", "volume", "dismount", f"{ltr}:"],
                        check=False, capture_output=True, text=True, timeout=10,
                    )
                    notes.append(f"fsutil dismount {ltr}: rc={sub.returncode}")
                except (OSError, subprocess.TimeoutExpired) as exc:
                    notes.append(f"fsutil dismount {ltr}: error {exc}")
    except (OSError, subprocess.TimeoutExpired) as exc:
        notes.append(f"Get-Partition probe error: {exc}")
    return notes


async def _write_windows(
    source: BinaryIO,
    device: str,
    chunk_size: int,
    progress: Optional[ProgressCallback],
    image_size: int,
    expected_device_size: int,
    expected_identity: Optional[_DestinationIdentity],
    verify: bool,
    *,
    expected_candidate: Optional[SdcardDevice] = None,
) -> tuple[int, list[str], str, Optional[str]]:
    """Raw write on Windows with pinned source and destination handles."""
    notes: list[str] = []
    disk_num = _parse_physical_drive_number(device)
    if disk_num is None:
        raise ValueError(
            f"Could not parse a PhysicalDriveN number from device={device!r}; "
            "Windows raw writes expect e.g. \\\\.\\PhysicalDrive2."
        )

    _revalidate_destination(
        device,
        "windows",
        expected_device_size=expected_device_size,
        image_size=image_size,
        expected_candidate=expected_candidate,
    )

    # 1. Dismount any mounted volumes hosted on this disk.
    notes.extend(_windows_dismount_volumes(disk_num))

    # 2. Take the disk offline via diskpart so Windows doesn't reclaim it
    #    during the write (matches write_am3_bb_sd_physical_windows.ps1).
    ok, log = _windows_disk_offline(disk_num, offline=True)
    notes.append(f"diskpart offline disk {disk_num}: ok={ok}\n{log}")
    if not ok:
        notes.append("WARN: diskpart offline failed; attempting raw write anyway")

    bytes_written = 0
    copied_sha256 = ""
    readback_sha256: Optional[str] = None
    readback_started = False
    failure = None
    try:
        # 3. Keep one destination handle pinned from identity check through
        #    write and optional readback verification.
        with _open_destination(device, expected_identity) as destination:
            bytes_written, copied_sha256 = await _run_owned_io(
                _stream_copy_blocking,
                source,
                destination,
                chunk_size,
                image_size,
                progress,
            )
            if verify:
                notes.append(_prepare_readback_cache(destination, image_size, "windows"))
                readback_started = True
                readback_sha256 = await _run_owned_io(
                    _hash_written_image,
                    destination,
                    image_size,
                    chunk_size,
                )
    except Exception as error:
        failure = _write_failure(error, bytes_written, notes, readback_started, readback_sha256)
    finally:
        # 4. Bring the disk back online regardless of success/failure.
        try:
            ok_online, log_online = _windows_disk_offline(disk_num, offline=False)
            notes.append(f"diskpart online disk {disk_num}: ok={ok_online}\n{log_online}")
            if not ok_online:
                raise OSError("failed to restore the destination disk online after raw I/O")
        except Exception as error:
            notes.append(f"diskpart online cleanup failed: {error}")
            if failure is None:
                failure = _write_failure(error, bytes_written, notes, readback_started, readback_sha256)

    if failure is not None:
        raise failure

    return bytes_written, notes, copied_sha256, readback_sha256


async def _run_owned_io(function: Callable, *args):
    """Retain an I/O worker through cancellation, including repeated requests.

    Keep an executor Future rather than an intermediate Task, so graceful
    loop shutdown cannot cancel that Task while its thread still uses the
    handles. Wait without cancelling the Future and drain it before
    propagating cancellation. Enclosing context managers can then close the
    handles and Windows can restore the disk online. Cancellation during copy
    lets that phase finish (including sync), without reporting success or
    starting verification. Context propagation matches ``asyncio.to_thread``.
    """

    context = contextvars.copy_context()
    worker = asyncio.get_running_loop().run_in_executor(None, context.run, function, *args)
    cancellation = None
    while not worker.done():
        try:
            # Cancelling wait() retires only its waiter; it does not cancel
            # the Future in this set. Unlike shield(), it also avoids Python
            # 3.14's unconditional error log for a cancelled shield whose
            # still-owned worker later fails during the drain.
            await asyncio.wait({worker})
        except asyncio.CancelledError as error:
            if cancellation is None:
                cancellation = error
    if cancellation is not None:
        if not worker.cancelled():
            worker.exception()
        raise cancellation
    return worker.result()


def _stream_copy_blocking(
    source: BinaryIO,
    destination: BinaryIO,
    chunk_size: int,
    expected_size: int,
    progress: Optional[ProgressCallback],
) -> tuple[int, str]:
    """Copy between pinned handles, returning measured bytes and their hash.

    Only the admitted source handle is read.
    The digest therefore describes the exact bytes sent to the destination,
    rather than a second pathname lookup. Partial destination writes are
    retried and counted exactly.
    """
    total = 0
    copied_digest = hashlib.sha256()
    source.seek(0)
    try:
        destination.seek(0)
    except OSError as exc:
        raise _RawCopyError(f"destination seek failed before write: {exc}", total) from exc

    while total < expected_size:
        try:
            buf = source.read(min(chunk_size, expected_size - total))
        except OSError as exc:
            raise _RawCopyError(f"source read failed: {exc}", total) from exc
        if not buf:
            break
        copied_digest.update(buf)
        view = memoryview(buf)
        while view:
            try:
                written = destination.write(view)
            except OSError as exc:
                raise _RawCopyError(f"destination write failed: {exc}", total) from exc
            if written is None:
                written = len(view)
            if written <= 0:
                raise _RawCopyError(
                    f"destination returned a short write after {total} bytes",
                    total,
                )
            view = view[written:]
            total += written
        if progress is not None:
            try:
                progress(total, expected_size)
            except Exception:
                # progress callback errors must never abort the write
                pass

    if source.read(1):
        raise _RawCopyError(
            "source image grew after validation; only the pinned original size "
            "was written and the result is refused",
            total,
        )

    try:
        destination.flush()
        os.fsync(destination.fileno())
    except OSError as exc:
        raise _RawCopyError(
            f"destination flush/sync failed: {exc}; media durability is unconfirmed; "
            "do not boot this media",
            total,
        ) from exc

    final_source_stat = os.fstat(source.fileno())
    if final_source_stat.st_size != expected_size:
        raise _RawCopyError(
            "source image size changed while writing: "
            f"expected {expected_size}, now {final_source_stat.st_size}",
            total,
        )
    if expected_size and total != expected_size:
        raise _RawCopyError(
            f"Short write: copied {total} of {expected_size} bytes "
            "from the pinned source handle",
            total,
        )
    return total, copied_digest.hexdigest()


def _open_destination(
    device: str,
    expected_identity: Optional[_DestinationIdentity],
) -> BinaryIO:
    """Open one destination handle and bind it to the preflight identity."""

    destination = open(device, "r+b", buffering=0)
    try:
        if expected_identity is not None:
            opened_identity = _stat_identity(os.fstat(destination.fileno()))
            if opened_identity != expected_identity:
                raise IOError(
                    "destination identity changed between preflight and raw open; "
                    "refusing to write"
                )
        return destination
    except Exception:
        destination.close()
        raise


def _revalidate_destination(
    device: str,
    platform: str,
    *,
    expected_device_size: int,
    image_size: int,
    expected_candidate: Optional[SdcardDevice] = None,
) -> int:
    """Repeat the destructive-device safety probe immediately before open."""

    if expected_candidate is not None:
        current = inspect_sdcard_device(device, platform)
        if current != expected_candidate:
            raise DeviceSelectionError("destination_changed", "Destination metadata changed after preflight.")
        return current.size_bytes

    current_size, is_os_disk = probe_device(device, platform)
    if is_os_disk:
        raise IOError("destination now identifies as the OS disk; refusing to write")
    if expected_device_size and current_size != expected_device_size:
        shown = current_size if current_size else "unknown"
        raise IOError(
            "destination size/identity changed after preflight: "
            f"expected {expected_device_size} bytes, now {shown}"
        )
    if current_size and current_size < image_size:
        raise IOError(
            f"destination is now {current_size} bytes but image is {image_size} bytes"
        )
    return current_size


# ----------------------------------------------------------------------
# Linux / macOS raw write
# ----------------------------------------------------------------------


async def _write_unix(
    source: BinaryIO,
    device: str,
    chunk_size: int,
    progress: Optional[ProgressCallback],
    image_size: int,
    platform: str,
    expected_device_size: int,
    expected_identity: Optional[_DestinationIdentity],
    verify: bool,
    *,
    expected_candidate: Optional[SdcardDevice] = None,
) -> tuple[int, list[str], str, Optional[str]]:
    notes: list[str] = []
    if platform == "macos":
        if expected_candidate is not None:
            _revalidate_destination(device, platform, expected_device_size=expected_device_size,
                                    image_size=image_size, expected_candidate=expected_candidate)
        # Unmount any active mounts before raw write.
        try:
            proc = subprocess.run(
                ["diskutil", "unmountDisk", device],
                check=False, capture_output=True, text=True, timeout=30,
            )
            notes.append(f"diskutil unmountDisk {device}: rc={proc.returncode} {proc.stdout.strip()}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            notes.append(f"diskutil unmountDisk {device}: error {exc}")

    _revalidate_destination(
        device,
        platform,
        expected_device_size=expected_device_size,
        image_size=image_size,
        expected_candidate=expected_candidate,
    )

    if progress is not None:
        try:
            progress(0, image_size)
        except Exception:
            pass
    notes.append("writer: pinned-handle streaming copy (no source pathname reopen)")
    bytes_written = 0
    readback_started = False
    readback_sha256: Optional[str] = None
    try:
        with _open_destination(device, expected_identity) as destination:
            bytes_written, copied_sha256 = await _run_owned_io(
                _stream_copy_blocking,
                source,
                destination,
                chunk_size,
                image_size,
                progress,
            )
            if verify:
                notes.append(_prepare_readback_cache(destination, image_size, platform))
                readback_started = True
                readback_sha256 = await _run_owned_io(
                    _hash_written_image,
                    destination,
                    image_size,
                    chunk_size,
                )
    except Exception as error:
        raise _write_failure(error, bytes_written, notes, readback_started, readback_sha256) from error
    return bytes_written, notes, copied_sha256, readback_sha256


# ----------------------------------------------------------------------
# Top-level entry point
# ----------------------------------------------------------------------


def _capacity_refusal(device: str, dev_size: int, image_size: int, yes: bool) -> Optional[tuple[str, str]]:
    if not dev_size and not yes:
        return ("unknown_capacity", f"device {device} size could not be probed (unknown). Refusing "
                "without --yes — confirm this is removable SD media (not an OS "
                "or large external disk), then re-run with --yes. OS disks "
                "remain refused regardless of --yes.")
    if dev_size and dev_size > OVERSIZED_DEVICE_BYTES and not yes:
        gb = dev_size / (1024 ** 3)
        return ("oversized", f"device {device} is {gb:.1f} GB (> 256 GB); refusing without --yes "
                "(likely an OS disk or large external storage). Use --yes only "
                "after confirming this is removable SD media; OS disks remain refused.")
    if dev_size and dev_size < image_size:
        return ("image_does_not_fit", f"device {device} is {dev_size} bytes but image is {image_size} bytes; "
                "the image would not fit. Choose a larger SD card or rebuild a smaller image.")
    return None


def readback_sdcard(device: str, image_size: int, expected_sha256: str) -> dict:
    """Read the authenticated image extent from one pinned whole card."""
    if (type(image_size) is not int or image_size <= 0
            or not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)):
        raise ValueError("Readback requires a positive image size and its SHA-256 digest.")
    platform = detect_platform()
    candidate = inspect_sdcard_device(device, platform, read_only=True)
    if candidate.size_bytes < image_size:
        raise DeviceSelectionError("image_does_not_fit", "The selected card is smaller than the signed image.")

    path = candidate.device
    expected_identity = None
    extra_flags = 0
    if platform != "windows":
        expected_identity = _capture_destination_identity(path)
        file_type = stat.S_IFBLK if platform == "linux" else stat.S_IFCHR
        if expected_identity is None or expected_identity.file_type != file_type:
            raise DeviceSelectionError("device_changed", "The selected path no longer names the whole raw device.")
        extra_flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

    with open(path, "rb", buffering=0, opener=lambda name, flags: os.open(name, flags | extra_flags)) as card:
        if expected_identity is not None and _stat_identity(os.fstat(card.fileno())) != expected_identity:
            raise DeviceSelectionError("device_changed", "The selected device changed during the read-only open.")
        if inspect_sdcard_device(path, platform, read_only=True) != candidate:
            raise DeviceSelectionError("device_changed", "The selected device changed before readback.")
        digest = _hash_image_extent(card, image_size, DEFAULT_CHUNK_SIZE_BYTES)
        if (inspect_sdcard_device(path, platform, read_only=True) != candidate
                or (expected_identity is not None and _capture_destination_identity(path) != expected_identity)):
            raise DeviceSelectionError("device_changed", "The selected device changed during readback.")

    matches = digest == expected_sha256
    return {
        "state": "card_verified" if matches else "card_mismatch",
        "success": matches,
        "device": path,
        "device_observation": asdict(candidate),
        "bytes_read": image_size,
        "sha256_source": expected_sha256,
        "sha256_readback": digest,
    }


def verify_classic_card(release_path: Path, device: str) -> dict:
    """Compare a previously prepared whole card with an authenticated Classic ZIP."""
    from .amlogic_native_sd import inspect_native_card

    if release_path.suffix.lower() != ".zip":
        raise ValueError("Select the publisher's signed Classic release ZIP.")
    release = inspect_native_card(release_path)
    if "source_archive" not in release:
        raise ValueError("Select the publisher's signed Classic release ZIP.")
    readback = readback_sdcard(device, release["image_bytes"], release["image_sha256"])
    return {
        **readback,
        "proof_scope": "signed_classic_full_image_readback" if readback["success"] else "full_image_digest_mismatch",
        "board_target": release["board_target"],
        "version": release["version"],
        "manifest_sha256": release["identity"]["manifest_sha256"],
        "source_archive": release["source_archive"],
        "lifecycle": release["lifecycle"],
    }


async def write_sdcard(
    img_path: Path,
    device: str,
    verify: bool = True,
    yes: bool = False,
    platform: str = "auto",
    chunk_size_bytes: int = DEFAULT_CHUNK_SIZE_BYTES,
    dry_run: bool = False,
    progress: Optional[ProgressCallback] = None,
    expected_sha256: Optional[str] = None,
    check_device: bool = False,
    expected_release_archive_sha256: Optional[str] = None,
    expected_device: Optional[SdcardDevice] = None,
    historical_recovery: bool = False,
) -> WriteResult:
    """Write ``img_path`` to ``device`` as a raw block image.

    Parameters
    ----------
    img_path: Path
        Raw image or signed Classic release ZIP. Its admitted image SHA256 is
        compared with the exact copied bytes and the full destination readback.
        A Classic ZIP always requires full readback and supplies a signed digest.
    device: str
        Target raw device. ``\\\\.\\PhysicalDriveN`` on Windows;
        ``/dev/sdX`` on Linux; ``/dev/rdiskN`` on macOS (the writer does
        NOT auto-substitute `rdisk` for `disk` — pass the raw form).
    verify: bool
        If True (default), read back and SHA256 every image byte from the
        destination after syncing, then compare against the source digest.
    yes: bool
        Required to write to a device whose total size is > 256 GB
        (likely an OS / data disk). OS-disk-mounting devices are
        refused regardless of this flag.
    platform: str
        One of ``"auto"``, ``"windows"``, ``"linux"``, ``"macos"``.
    chunk_size_bytes: int
        IO chunk size. 4 MiB is the sweet spot for SD cards.
    dry_run: bool
        If True, validate/hash the local source and emit a plan dict. Explicit
        check_device also reads host disk metadata during the preview.
    progress: callable | None
        Optional callback ``(bytes_written, total_bytes)``.
    expected_sha256: str | None
        Optional trusted/expected SHA256 the SOURCE image must match
        BEFORE any block device is opened (CE-159, fail-closed). When
        omitted, a ``<img>.sha256`` sidecar is auto-detected. A
        mismatch — or a present-but-unparseable raw image sidecar — is a hard
        refusal that touches no device. Absent any reference, behavior
        is byte-identical to the pre-CE-159 writer.
    check_device: bool
        Require current whole-device inventory and a capacity check. A real
        write checks the observation again before physical device operations.
    expected_release_archive_sha256: str | None
        Require the exact signed Classic ZIP from an earlier review.
    expected_device: SdcardDevice | None
        Require the host observation shown in an earlier destination review.
        This also enables the current whole-device inventory checks.
    """
    started = time.monotonic()
    plat = detect_platform(platform)
    check_device = check_device or expected_device is not None

    result_template = dict(
        success=False,
        bytes_written=0,
        sha256_match=None,
        duration_s=0.0,
        platform=plat,
        device=device,
        image_path=str(img_path),
        sha256_source=None,
        sha256_readback_sample=None,
        errors=[],
        dry_run=dry_run,
        plan=None,
    )

    img_path = Path(img_path)

    # --- input validation ----------------------------------------------
    if type(chunk_size_bytes) is not int or chunk_size_bytes <= 0:
        result_template["errors"].append("chunk_size_bytes must be a positive integer")
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    if not device or device.strip() == "":
        result_template["errors"].append(
            "device argument is empty; pass a raw removable device such as "
            "\\\\.\\PhysicalDriveN, /dev/sdX, or /dev/rdiskN"
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    analysis_refusal = _analysis_artifact_refusal(img_path)
    if analysis_refusal:
        result_template["errors"].append(analysis_refusal)
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    release = None
    try:
        if img_path.suffix.lower() == ".zip":
            if not verify:
                raise ValueError("Signed Classic release ZIPs require full-image readback. Remove --no-verify.")
            source, source_stat, release = _open_classic_zip(img_path)
            result_template["source_release"] = release
        else:
            if expected_release_archive_sha256 is not None:
                raise ValueError("The reviewed signed Classic ZIP is required.")
            source, source_stat = _open_source_image(img_path)
    except (OSError, ValueError) as exc:
        message = str(exc)
        if "image file not found" in message:
            message += "; build or locate the .img before selecting a physical device"
        result_template["errors"].append(message)
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    if expected_release_archive_sha256 is not None and release["archive"]["sha256"] != expected_release_archive_sha256:
        source.close()
        result_template["errors"].append("The signed Classic ZIP changed since review. Select and verify the release again.")
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    image_size = source_stat.st_size
    if image_size <= 0:
        source.close()
        result_template["errors"].append(f"image file is empty: {img_path}")
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    # Hash the exact handle that will later feed the destination.
    try:
        sha_source = _hash_open_file(source)
        result_template["sha256_source"] = sha_source
    except OSError as exc:
        source.close()
        result_template["errors"].append(f"failed to hash source image: {exc}")
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    expected = (expected_sha256 or "").strip().lower() or None
    expected_source = "--expected-sha256"
    if release is not None and sha_source != release["image"]["sha256"]:
        source.close()
        result_template["errors"].append("image signature/hash verification failed for the staged signed Classic image")
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)
    if expected is None and release is None:
        discovered = _discover_expected_sha256(img_path)
        if discovered is not None:
            expected, expected_source = discovered
    if expected is not None and (expected == "" or expected != sha_source.lower()):
        source.close()
        shown = expected if expected else "<unparseable>"
        result_template["errors"].append(
            "image signature/hash verification failed before write: "
            f"expected sha256 {shown} (from {expected_source}) but image "
            f"hashes to {sha_source}. Refusing to write an "
            "unverified/tampered SD image; no block device was touched."
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    from dcent_toolbox.core.release_pins import lookup_superseded_digest

    superseded = lookup_superseded_digest(sha_source)

    plan = {
        "platform": plat,
        "device": device,
        "image_path": str(img_path),
        "image_size_bytes": image_size,
        "device_size_bytes": 0,
        "device_probe_state": "not_attempted_dry_run",
        "chunk_size_bytes": chunk_size_bytes,
        "verify": verify,
        "verification_scope": "full_image_sha256" if verify else "not_performed",
        "yes": yes,
        "sha256_source": sha_source,
        "historical_recovery": bool(historical_recovery),
    }
    if superseded is not None:
        plan["superseded_digest"] = superseded.to_dict()
    if dry_run and not check_device:
        source.close()
        result_template["plan"] = plan
        result_template["success"] = True
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    if superseded is not None and not dry_run and not historical_recovery:
        source.close()
        result_template["plan"] = plan
        result_template["errors"].append(superseded.refusal_message())
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    # --- safety probes -------------------------------------------------
    candidate = None
    if check_device:
        try:
            candidate = inspect_sdcard_device(device, plat)
        except DeviceDiscoveryError as exc:
            source.close()
            state = exc.reason if isinstance(exc, DeviceSelectionError) else "inventory_unavailable"
            result_template["destination_check"] = {"state": state}
            result_template["errors"].append(str(exc))
            result_template["duration_s"] = time.monotonic() - started
            return WriteResult(**result_template)
        result_template["destination_check"] = {"state": "eligible", "observed": asdict(candidate)}
        if expected_device is not None and candidate != expected_device:
            source.close()
            result_template["destination_check"]["state"] = "destination_changed"
            result_template["errors"].append("The SD device changed since review. Select and review the destination again.")
            result_template["duration_s"] = time.monotonic() - started
            return WriteResult(**result_template)
        dev_size, is_os_disk = candidate.size_bytes, False
        plan["device_probe_state"] = "host_disk_metadata"
    else:
        dev_size, is_os_disk = probe_device(device, plat)
        plan["device_probe_state"] = "observed"
    plan["device_size_bytes"] = dev_size
    if is_os_disk:
        source.close()
        result_template["errors"].append(
            "operator guidance: pick the removable SD device; OS-disk writes "
            "are refused even when --yes is set"
        )
        result_template["errors"].append(
            f"refusing to write to OS disk (device {device} hosts the OS root partition); "
            "no override flag exists for this — pick a removable disk."
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    capacity_refusal = _capacity_refusal(device, dev_size, image_size, yes)
    if capacity_refusal is not None:
        source.close()
        state, message = capacity_refusal
        if candidate is not None:
            result_template["destination_check"]["state"] = state
            result_template["plan"] = plan
        result_template["errors"].append(message)
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    if dry_run:
        source.close()
        result_template["plan"] = plan
        result_template["success"] = True
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    destination_identity = _capture_destination_identity(device)

    # --- write ---------------------------------------------------------
    notes: list[str] = []
    bytes_written = 0
    copied_sha256 = ""
    readback_sha256 = None
    try:
        if plat == "windows":
            bytes_written, notes, copied_sha256, readback_sha256 = await _write_windows(
                source,
                device,
                chunk_size_bytes,
                progress,
                image_size,
                dev_size,
                destination_identity,
                verify,
                expected_candidate=candidate,
            )
        else:
            bytes_written, notes, copied_sha256, readback_sha256 = await _write_unix(
                source,
                device,
                chunk_size_bytes,
                progress,
                image_size,
                plat,
                dev_size,
                destination_identity,
                verify,
                expected_candidate=candidate,
            )
    except Exception as exc:
        if isinstance(exc, DeviceDiscoveryError) and candidate is not None:
            result_template["destination_check"]["state"] = (
                exc.reason if isinstance(exc, DeviceSelectionError) else "inventory_unavailable"
            )
        bytes_written = getattr(exc, "bytes_written", bytes_written)
        notes = getattr(exc, "io_notes", notes)
        scope = getattr(exc, "verification_scope", "not_performed")
        readback_sha256 = getattr(exc, "readback_sha256", None)
        result_template["errors"].append(f"raw write failed: {exc}")
        result_template["errors"].extend(notes)
        result_template["bytes_written"] = bytes_written
        result_template["verification_scope"] = scope
        if readback_sha256 is not None:
            result_template["sha256_readback"] = readback_sha256
            result_template["sha256_readback_sample"] = readback_sha256
            result_template["sha256_match"] = readback_sha256 == sha_source
        result_template["duration_s"] = time.monotonic() - started
        plan["verification_scope"] = scope
        plan["readback_bytes"] = (image_size if readback_sha256 is not None else
                                  None if scope == "full_image_sha256_incomplete" else 0)
        plan["io_notes"] = notes
        result_template["plan"] = plan
        return WriteResult(**result_template)
    finally:
        # _run_owned_io has retired every worker before this point, including
        # when CancelledError bypasses the procedural failure result above.
        source.close()

    result_template["bytes_written"] = bytes_written
    if copied_sha256 != sha_source:
        result_template["errors"].append(
            "source image changed after validation: exact bytes copied hash to "
            f"{copied_sha256}, expected {sha_source}; media is not accepted"
        )

    # --- verify --------------------------------------------------------
    if verify:
        result_template["sha256_readback"] = readback_sha256
        result_template["verification_scope"] = "full_image_sha256"
        result_template["sha256_readback_sample"] = readback_sha256
        match = sha_source == readback_sha256
        result_template["sha256_match"] = match
        if not match:
            result_template["errors"].append(
                "post-write full-image SHA256 mismatch: "
                f"source={sha_source[:16]}... "
                f"device={str(readback_sha256)[:16]}..."
            )

    plan["readback_bytes"] = image_size if verify else 0
    plan["io_notes"] = notes
    result_template["plan"] = plan

    result_template["success"] = (
        bytes_written == image_size
        and copied_sha256 == sha_source
        and (not verify or result_template["sha256_match"])
        and not result_template["errors"]
    )
    result_template["duration_s"] = time.monotonic() - started
    return WriteResult(**result_template)


def emit_manifest(result: WriteResult, manifest_path: Path) -> None:
    """Write the WriteResult.manifest dict to ``manifest_path`` as JSON.

    Best-effort: errors here are swallowed because the actual write has
    already succeeded or failed by the time we're called.
    """
    try:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(
            json.dumps(result.manifest, indent=2, sort_keys=True),
            encoding="utf-8",
        )
    except OSError:
        pass


__all__ = [
    "WriteResult",
    "write_sdcard",
    "detect_platform",
    "probe_device",
    "emit_manifest",
    "OVERSIZED_DEVICE_BYTES",
    "DEFAULT_CHUNK_SIZE_BYTES",
]
