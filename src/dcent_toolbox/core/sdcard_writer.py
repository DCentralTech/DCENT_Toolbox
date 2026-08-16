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
* A source image is admitted as one non-symlinked, single-link regular
  file handle. That same handle is inspected, hashed, and copied; the
  exact copied-byte digest must match the pre-write digest.
* The destination is safety-probed twice and its best-available identity
  is bound to the one handle used for write and readback.
* When ``verify=True`` (default), a small post-write SHA256 sample
  (first chunk, last chunk, and three random middle chunks) is read
  back from the raw device and compared against the source image.
  This is not a full re-hash of the device — that would double the
  write time on slow USB media — but it's enough to catch a wrong
  device / cable-pop / silent EOF.

`WriteResult` is the single return shape; ``errors`` is a list of
human-readable strings (empty on clean success), and ``sha256_match``
is ``None`` when ``verify=False`` was requested.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import platform as platform_module
import random
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import BinaryIO, Callable, Optional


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

    def to_dict(self) -> dict:
        return asdict(self)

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
            "sha256_readback_sample": self.sha256_readback_sample,
            "sha256_match": self.sha256_match,
            "success": self.success,
            "dry_run": self.dry_run,
            "errors": list(self.errors),
        }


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

    def __init__(self, message: str, bytes_written: int) -> None:
        super().__init__(message)
        self.bytes_written = bytes_written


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
    base = os.path.basename(device).rstrip("0123456789")
    try:
        with open("/proc/mounts", "r", encoding="utf-8") as mounts:
            for line in mounts:
                parts = line.split()
                if len(parts) < 2:
                    continue
                src, mnt = parts[0], parts[1]
                if mnt == "/" and (src == device or os.path.basename(src).startswith(base)):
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
                if src == device or os.path.basename(src).startswith(base):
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
        last_offset = (image_size // sample_chunk - 1) * sample_chunk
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
    verify_offsets: Optional[list[int]],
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
    try:
        # 3. Keep one destination handle pinned from identity check through
        #    write and optional readback verification.
        with _open_destination(device, expected_identity) as destination:
            bytes_written, copied_sha256 = await asyncio.to_thread(
                _stream_copy_blocking,
                source,
                destination,
                chunk_size,
                image_size,
                progress,
            )
            if verify_offsets is not None:
                readback_sha256 = await asyncio.to_thread(
                    _hash_sample_at_offsets_handle,
                    destination,
                    image_size,
                    verify_offsets,
                    VERIFY_SAMPLE_CHUNK_BYTES,
                )
    finally:
        # 4. Bring the disk back online regardless of success/failure.
        ok_online, log_online = _windows_disk_offline(disk_num, offline=False)
        notes.append(f"diskpart online disk {disk_num}: ok={ok_online}\n{log_online}")

    return bytes_written, notes, copied_sha256, readback_sha256


def _stream_copy_blocking(
    source: BinaryIO,
    destination: BinaryIO,
    chunk_size: int,
    expected_size: int,
    progress: Optional[ProgressCallback],
) -> tuple[int, str]:
    """Copy between pinned handles, returning measured bytes and their hash.

    Only the source handle opened by :func:`_open_source_image` is read.
    The digest therefore describes the exact bytes sent to the destination,
    rather than a second pathname lookup. Partial destination writes are
    retried and counted exactly.
    """
    total = 0
    copied_digest = hashlib.sha256()
    source.seek(0)
    try:
        destination.seek(0)
    except OSError:
        pass

    while total < expected_size:
        buf = source.read(min(chunk_size, expected_size - total))
        if not buf:
            break
        copied_digest.update(buf)
        view = memoryview(buf)
        while view:
            written = destination.write(view)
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
    except OSError:
        pass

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
) -> int:
    """Repeat the destructive-device safety probe immediately before open."""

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
    verify_offsets: Optional[list[int]],
) -> tuple[int, list[str], str, Optional[str]]:
    notes: list[str] = []
    if platform == "macos":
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
    )

    if progress is not None:
        try:
            progress(0, image_size)
        except Exception:
            pass
    notes.append("writer: pinned-handle streaming copy (no source pathname reopen)")
    with _open_destination(device, expected_identity) as destination:
        bytes_written, copied_sha256 = await asyncio.to_thread(
            _stream_copy_blocking,
            source,
            destination,
            chunk_size,
            image_size,
            progress,
        )
        readback_sha256: Optional[str] = None
        if verify_offsets is not None:
            readback_sha256 = await asyncio.to_thread(
                _hash_sample_at_offsets_handle,
                destination,
                image_size,
                verify_offsets,
                VERIFY_SAMPLE_CHUNK_BYTES,
            )
    return bytes_written, notes, copied_sha256, readback_sha256


# ----------------------------------------------------------------------
# Top-level entry point
# ----------------------------------------------------------------------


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
) -> WriteResult:
    """Write ``img_path`` to ``device`` as a raw block image.

    Parameters
    ----------
    img_path: Path
        Source image file. Must exist; we hash it before write (so we
        can compare a readback sample after).
    device: str
        Target raw device. ``\\\\.\\PhysicalDriveN`` on Windows;
        ``/dev/sdX`` on Linux; ``/dev/rdiskN`` on macOS (the writer does
        NOT auto-substitute `rdisk` for `disk` — pass the raw form).
    verify: bool
        If True (default), read back a SHA256 sample from the device
        after writing and compare against the source image.
    yes: bool
        Required to write to a device whose total size is > 256 GB
        (likely an OS / data disk). OS-disk-mounting devices are
        refused regardless of this flag.
    platform: str
        One of ``"auto"``, ``"windows"``, ``"linux"``, ``"macos"``.
    chunk_size_bytes: int
        IO chunk size. 4 MiB is the sweet spot for SD cards.
    dry_run: bool
        If True, validate/hash only the local source and emit a plan dict.
        Do not probe, open, unmount, or otherwise contact the device.
    progress: callable | None
        Optional callback ``(bytes_written, total_bytes)``.
    expected_sha256: str | None
        Optional trusted/expected SHA256 the SOURCE image must match
        BEFORE any block device is opened (CE-159, fail-closed). When
        omitted, a ``<img>.sha256`` sidecar is auto-detected. A
        mismatch — or a present-but-unparseable sidecar — is a hard
        refusal that touches no device. Absent any reference, behavior
        is byte-identical to the pre-CE-159 writer.
    """
    started = time.monotonic()
    plat = detect_platform(platform)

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
    if not device or device.strip() == "":
        result_template["errors"].append(
            "device argument is empty; pass a raw removable device such as "
            "\\\\.\\PhysicalDriveN, /dev/sdX, or /dev/rdiskN"
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    try:
        source, source_stat = _open_source_image(img_path)
    except ValueError as exc:
        message = str(exc)
        if "not found" in message:
            message += "; build or locate the .img before selecting a physical device"
        result_template["errors"].append(message)
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    analysis_refusal = _analysis_artifact_refusal(img_path)
    if analysis_refusal:
        source.close()
        result_template["errors"].append(analysis_refusal)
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
    if expected is None:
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

    # Dry-run is local-only. It must not probe, open, dismount, or otherwise
    # contact the named destination device.
    if dry_run:
        source.close()
        result_template["plan"] = {
            "platform": plat,
            "device": device,
            "image_path": str(img_path),
            "image_size_bytes": image_size,
            "device_size_bytes": 0,
            "device_probe_state": "not_attempted_dry_run",
            "chunk_size_bytes": chunk_size_bytes,
            "verify": verify,
            "yes": yes,
            "sha256_source": sha_source,
        }
        result_template["success"] = True
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    # --- safety probes -------------------------------------------------
    dev_size, is_os_disk = probe_device(device, plat)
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

    # Unknown size (probe_device returned 0 — WMIC/PowerShell/lseek
    # failed): the oversized + fit gates below are both skipped when
    # dev_size is falsy, so an unprobeable device would otherwise slip
    # straight to the write. Treat unknown size as "needs confirmation":
    # refuse a real write without --yes. Dry-run still plans (no write).
    if not dev_size and not yes:
        source.close()
        result_template["errors"].append(
            f"device {device} size could not be probed (unknown). Refusing "
            "without --yes — confirm this is removable SD media (not an OS "
            "or large external disk), then re-run with --yes. OS disks "
            "remain refused regardless of --yes."
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    if dev_size and dev_size > OVERSIZED_DEVICE_BYTES and not yes:
        source.close()
        gb = dev_size / (1024 ** 3)
        result_template["errors"].append(
            f"device {device} is {gb:.1f} GB (> 256 GB); refusing without --yes "
            "(likely an OS disk or large external storage). Use --yes only "
            "after confirming this is removable SD media; OS disks remain refused."
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    if dev_size and dev_size < image_size:
        source.close()
        result_template["errors"].append(
            f"device {device} is {dev_size} bytes but image is {image_size} bytes; "
            "the image would not fit. Choose a larger SD card or rebuild a smaller image."
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    destination_identity = _capture_destination_identity(device)
    plan = {
        "platform": plat,
        "device": device,
        "image_path": str(img_path),
        "image_size_bytes": image_size,
        "device_size_bytes": dev_size,
        "device_probe_state": "observed",
        "chunk_size_bytes": chunk_size_bytes,
        "verify": verify,
        "yes": yes,
        "sha256_source": sha_source,
    }

    verify_offsets = (
        _sample_offsets(image_size, VERIFY_SAMPLE_CHUNK_BYTES) if verify else None
    )
    source_sample_sha256 = None
    if verify_offsets is not None:
        try:
            source_sample_sha256 = _hash_sample_at_offsets_handle(
                source,
                image_size,
                verify_offsets,
                VERIFY_SAMPLE_CHUNK_BYTES,
            )
        except OSError as exc:
            source.close()
            result_template["errors"].append(f"failed to sample source image: {exc}")
            result_template["duration_s"] = time.monotonic() - started
            result_template["plan"] = plan
            return WriteResult(**result_template)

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
                verify_offsets,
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
                verify_offsets,
            )
    except Exception as exc:
        source.close()
        bytes_written = getattr(exc, "bytes_written", bytes_written)
        result_template["errors"].append(f"raw write failed: {exc}")
        result_template["errors"].extend(notes)
        result_template["bytes_written"] = bytes_written
        result_template["duration_s"] = time.monotonic() - started
        result_template["plan"] = plan
        return WriteResult(**result_template)

    result_template["bytes_written"] = bytes_written
    if copied_sha256 != sha_source:
        result_template["errors"].append(
            "source image changed after validation: exact bytes copied hash to "
            f"{copied_sha256}, expected {sha_source}; media is not accepted"
        )

    # --- verify --------------------------------------------------------
    if verify:
        result_template["sha256_readback_sample"] = readback_sha256
        match = source_sample_sha256 == readback_sha256
        result_template["sha256_match"] = match
        if not match:
            result_template["errors"].append(
                "post-write SHA256 sample mismatch: "
                f"source={str(source_sample_sha256)[:16]}... "
                f"device={str(readback_sha256)[:16]}..."
            )

    plan["readback_offsets"] = verify_offsets or []
    result_template["plan"] = plan

    result_template["success"] = (
        bytes_written == image_size
        and copied_sha256 == sha_source
        and (not verify or result_template["sha256_match"])
        and not result_template["errors"]
    )
    source.close()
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
