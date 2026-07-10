# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Cross-platform raw SD-card writer used by `dcent sdcard write`.

This module is a Python port of the Windows raw-write logic in
`dcentos/scripts/write_am3_bb_sd_physical_windows.ps1` plus
the Linux/macOS `dd`-based fallbacks. It exists so DCENT_Toolbox can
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
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Awaitable, Callable, Optional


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
    image_path: Path,
    device: str,
    chunk_size: int,
    progress: Optional[ProgressCallback],
    image_size: int,
) -> tuple[int, list[str]]:
    """Raw write on Windows. Returns (bytes_written, log_lines)."""
    notes: list[str] = []
    disk_num = _parse_physical_drive_number(device)
    if disk_num is None:
        raise ValueError(
            f"Could not parse a PhysicalDriveN number from device={device!r}; "
            "Windows raw writes expect e.g. \\\\.\\PhysicalDrive2."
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
    try:
        # 3. Open the raw device and stream the image into it.
        # Use the measured byte count returned by _stream_copy_blocking rather
        # than asserting image_size; the function raises IOError on a short
        # write, but capturing total directly satisfies the WriteResult contract.
        bytes_written = await asyncio.to_thread(
            _stream_copy_blocking,
            str(image_path), device, chunk_size, image_size, progress,
        )
    finally:
        # 4. Bring the disk back online regardless of success/failure.
        ok_online, log_online = _windows_disk_offline(disk_num, offline=False)
        notes.append(f"diskpart online disk {disk_num}: ok={ok_online}\n{log_online}")

    return bytes_written, notes


def _stream_copy_blocking(
    src_path: str,
    dst_path: str,
    chunk_size: int,
    expected_size: int,
    progress: Optional[ProgressCallback],
) -> int:
    """Blocking helper: binary copy src -> dst with progress callbacks.

    Returns the number of bytes actually written. Raises IOError on a
    short write so the caller can propagate the error rather than
    reporting optimistic byte counts.

    The destination is opened in ``rb+`` so we can write to a raw block
    device on Windows (`open("\\\\.\\PhysicalDriveN", "rb+")`) without
    truncating it. On Linux/macOS, the same call works against
    `/dev/sdX` / `/dev/rdiskN`.
    """
    total = 0
    with open(src_path, "rb") as src, open(dst_path, "rb+") as dst:
        try:
            dst.seek(0)
        except OSError:
            pass
        while True:
            buf = src.read(chunk_size)
            if not buf:
                break
            dst.write(buf)
            total += len(buf)
            if progress is not None:
                try:
                    progress(total, expected_size)
                except Exception:
                    # progress callback errors must never abort the write
                    pass
        try:
            dst.flush()
            os.fsync(dst.fileno())
        except OSError:
            pass
    if expected_size and total != expected_size:
        raise IOError(
            f"Short write: copied {total} of {expected_size} bytes "
            f"from {src_path!r} to {dst_path!r}"
        )
    return total


# ----------------------------------------------------------------------
# Linux / macOS raw write
# ----------------------------------------------------------------------


async def _write_unix(
    image_path: Path,
    device: str,
    chunk_size: int,
    progress: Optional[ProgressCallback],
    image_size: int,
    platform: str,
) -> tuple[int, list[str]]:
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

    bs = f"{chunk_size}"
    cmd = ["dd", f"if={str(image_path)}", f"of={device}", f"bs={bs}", "conv=fsync"]
    if platform == "linux":
        cmd.append("status=progress")
    notes.append(f"command: {' '.join(cmd)}")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        notes.append(f"failed to launch dd: {exc}")
        raise

    bytes_written = 0
    if progress is not None:
        try:
            progress(0, image_size)
        except Exception:
            pass

    # We can't get reliable byte-by-byte progress from `dd status=progress`
    # without parsing free-form output (the wording varies across coreutils
    # versions). Drain pipes so dd doesn't block, then return the size dd
    # reports on completion.
    stdout_b, stderr_b = await proc.communicate()
    stderr = (stderr_b or b"").decode(errors="replace")
    stdout = (stdout_b or b"").decode(errors="replace")
    notes.append(f"dd stderr tail: {stderr.strip()[-512:]}")
    notes.append(f"dd stdout tail: {stdout.strip()[-512:]}")

    if proc.returncode != 0:
        raise IOError(f"dd exited rc={proc.returncode}; stderr tail: {stderr.strip()[-256:]}")

    bytes_written = image_size
    if progress is not None:
        try:
            progress(bytes_written, image_size)
        except Exception:
            pass
    return bytes_written, notes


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
        If True, validate everything and emit a plan dict in the result,
        but do not open the device.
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
    if not img_path.is_file():
        result_template["errors"].append(
            f"image file not found: {img_path}; build or locate the .img "
            "before selecting a physical device"
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    if not device or device.strip() == "":
        result_template["errors"].append(
            "device argument is empty; pass a raw removable device such as "
            "\\\\.\\PhysicalDriveN, /dev/sdX, or /dev/rdiskN"
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    image_size = img_path.stat().st_size
    if image_size <= 0:
        result_template["errors"].append(f"image file is empty: {img_path}")
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    # --- safety probes -------------------------------------------------
    dev_size, is_os_disk = probe_device(device, plat)
    if is_os_disk:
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
    if not dev_size and not yes and not dry_run:
        result_template["errors"].append(
            f"device {device} size could not be probed (unknown). Refusing "
            "without --yes — confirm this is removable SD media (not an OS "
            "or large external disk), then re-run with --yes. OS disks "
            "remain refused regardless of --yes."
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    if dev_size and dev_size > OVERSIZED_DEVICE_BYTES and not yes:
        gb = dev_size / (1024 ** 3)
        result_template["errors"].append(
            f"device {device} is {gb:.1f} GB (> 256 GB); refusing without --yes "
            "(likely an OS disk or large external storage). Use --yes only "
            "after confirming this is removable SD media; OS disks remain refused."
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    if dev_size and dev_size < image_size:
        result_template["errors"].append(
            f"device {device} is {dev_size} bytes but image is {image_size} bytes; "
            "the image would not fit. Choose a larger SD card or rebuild a smaller image."
        )
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    # --- hash source up front (cheap; the read pass primes page cache) -
    try:
        sha_source = _hash_image_file(img_path)
        result_template["sha256_source"] = sha_source
    except OSError as exc:
        result_template["errors"].append(f"failed to hash source image: {exc}")
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    # --- signature / hash gate (CE-159, additive + fail-closed) --------
    # Verify the SOURCE image against a trusted/expected SHA256 BEFORE we
    # open any block device or invoke dd. This is distinct from the
    # POST-write readback below (which only proves card==file, never
    # file==trusted). Precedence: explicit ``expected_sha256`` wins; else
    # a ``<img>.sha256`` sidecar is auto-detected. Absent any reference
    # this whole block is inert and behavior is byte-identical to before.
    # A resolved reference that does NOT match (or a present-but-
    # unparseable sidecar) is a HARD REFUSAL: we never raw-write an
    # unverified/tampered image, and no device is touched. The gate runs
    # ahead of the dry-run return too, so even a plan surfaces the refusal.
    expected = (expected_sha256 or "").strip().lower() or None
    expected_source = "--expected-sha256"
    if expected is None:
        discovered = _discover_expected_sha256(img_path)
        if discovered is not None:
            expected, expected_source = discovered
    if expected is not None:
        # ``expected == ""`` is the present-but-unparseable-sidecar
        # sentinel from _discover_expected_sha256 — treat as a refusal.
        if expected == "" or expected != sha_source.lower():
            shown = expected if expected else "<unparseable>"
            result_template["errors"].append(
                "image signature/hash verification failed before write: "
                f"expected sha256 {shown} (from {expected_source}) but image "
                f"hashes to {sha_source}. Refusing to write an "
                "unverified/tampered SD image; no block device was touched."
            )
            result_template["bytes_written"] = 0
            result_template["duration_s"] = time.monotonic() - started
            return WriteResult(**result_template)

    plan = {
        "platform": plat,
        "device": device,
        "image_path": str(img_path),
        "image_size_bytes": image_size,
        "device_size_bytes": dev_size,
        "chunk_size_bytes": chunk_size_bytes,
        "verify": verify,
        "yes": yes,
        "sha256_source": sha_source,
    }

    if dry_run:
        result_template["plan"] = plan
        result_template["success"] = True
        result_template["duration_s"] = time.monotonic() - started
        return WriteResult(**result_template)

    # --- write ---------------------------------------------------------
    notes: list[str] = []
    bytes_written = 0
    try:
        if plat == "windows":
            bytes_written, notes = await _write_windows(
                img_path, device, chunk_size_bytes, progress, image_size,
            )
        else:
            bytes_written, notes = await _write_unix(
                img_path, device, chunk_size_bytes, progress, image_size, plat,
            )
    except Exception as exc:
        result_template["errors"].append(f"raw write failed: {exc}")
        result_template["errors"].extend(notes)
        result_template["bytes_written"] = bytes_written
        result_template["duration_s"] = time.monotonic() - started
        result_template["plan"] = plan
        return WriteResult(**result_template)

    result_template["bytes_written"] = bytes_written

    # --- verify --------------------------------------------------------
    if verify:
        try:
            offsets = _sample_offsets(image_size, VERIFY_SAMPLE_CHUNK_BYTES)
            src_hash = _hash_sample_at_offsets(img_path, offsets, VERIFY_SAMPLE_CHUNK_BYTES)
            dev_hash = _hash_sample_at_offsets_raw_device(
                device, img_path, offsets, VERIFY_SAMPLE_CHUNK_BYTES,
            )
            result_template["sha256_readback_sample"] = dev_hash
            match = (src_hash == dev_hash)
            result_template["sha256_match"] = match
            if not match:
                result_template["errors"].append(
                    "post-write SHA256 sample mismatch: "
                    f"source={src_hash[:16]}... device={dev_hash[:16]}..."
                )
        except OSError as exc:
            result_template["errors"].append(f"readback verify failed: {exc}")
            result_template["sha256_match"] = False

    plan["readback_offsets"] = []
    if verify:
        plan["readback_offsets"] = _sample_offsets(image_size, VERIFY_SAMPLE_CHUNK_BYTES)
    result_template["plan"] = plan

    result_template["success"] = (
        bytes_written == image_size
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
