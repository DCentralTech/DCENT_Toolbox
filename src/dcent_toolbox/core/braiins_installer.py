# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BraiinsOS SSH installer for stock Antminer S9.

Handles uploading and running the BraiinsOS SSH installation package on
supported classic S9/S9i/S9j/R4 miners. This legacy SSH route uses
BraiinsOS to repartition their stock NAND before a subsequent DCENT_OS
installation. It is not a prerequisite for other installation methods;
S9 SE and S9k use their separate native C43 SD image route.

Key learnings from live testing on stock S9 miners:
  - Stock S9 dropbear (2012.55) has a ~2048 byte command buffer limit.
    All commands must be uploaded as scripts, not passed inline.
  - NAND tools (flash_erase, nandwrite) are in /usr/sbin/, not /usr/bin/.
  - stage1.sh takes 8 positional args:
      HWID pool_user psu_power_limit keep_net_config keep_hostname
      keep_pools auto_upgrade dry_run
  - Reboot on stock S9 requires ``kill -15 1`` (reboot/init not in PATH).
  - fw_printenv must be copied to /usr/local/bin/ and symlinked as fw_setenv.
  - ld-musl-armhf.so.1 must be copied to /lib/.
  - BraiinsOS validates: ctrl_bd must be "XILINX", MTD hash must match,
    miner model must be S9/S9i/S9j/R4.
  - First boot has two stages: initial boot + stage2 NAND setup + second
    reboot. Takes 5-10 minutes total.
  - The SSH package contains firmware/ and system/ directories with the
    required binaries and scripts.

BraiinsOS SSH package contents:
    firmware/
        CONTROL         — metadata (Version, Model, Timestamp)
        boot.bin        — FSBL + bitstream
        fit.itb         — FIT image (kernel + DTB)
        stage1.sh       — first-stage installer script
        stage2.tgz      — second-stage archive (unpacked on first boot)
        system.bit.gz   — FPGA bitstream (gzipped)
        u-boot.img      — U-Boot binary
        uboot_env.bin   — U-Boot environment
        uboot_env.config — env layout config
        JSON.awk        — JSON parser for shell scripts
        jq.awk          — jq-like AWK utility
    system/
        fw_printenv     — U-Boot env read/write tool
        ld-musl-armhf.so.1 — musl libc (required by fw_printenv)
        sftp-server     — OpenSSH SFTP server binary
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import os
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from dcent_toolbox.transport.ssh_session import SSHSession
from dcent_toolbox.utils.logging import log


# --- Constants ---

BRAIINS_PACKAGE_URL = (
    "https://feeds.braiins-os.com/22.08.1/"
    "braiins-os_am1-s9_ssh_2022-09-27-0-26ba61b9-22.08.1-plus.tar.gz"
)
"""Download URL for BraiinsOS 22.08.1 SSH installer package."""

BRAIINS_PACKAGE_FILENAME = "braiins-os_am1-s9_ssh_22.08.1-plus.tar.gz"
BRAIINS_PACKAGE_FILENAME_FULL = "braiins-os_am1-s9_ssh_2022-09-27-0-26ba61b9-22.08.1-plus.tar.gz"
"""Expected filename of the bundled BraiinsOS SSH package."""

# --- SHA256 fail-closed pin ---
#
# Canonical SHA256 of the bundled BraiinsOS SSH package
# (packages/braiins-os_am1-s9_ssh_22.08.1-plus.tar.gz, 34,638,686 bytes).
# Mirrors the fail-closed pattern used by `core/vnish_sd_builder.py`
# (SOURCE_HASH_MISMATCH outcome). The package is the upstream Braiins
# Systems S.A. release fetched from BRAIINS_PACKAGE_URL above and shipped
# verbatim. If the SHA256 of the file on disk does not match this pin,
# `_extract_package` raises `BraiinsPackageHashMismatch` with a
# proof_ladder_state="local_artifact_only" envelope (the package was not
# trusted; no SSH/NAND contact happened). NEVER auto-redownload, NEVER
# warn-and-proceed: a tampered or swapped package on the install machine
# is an operator-investigation event, not a recoverable runtime error.
BRAIINS_PACKAGE_SHA256_EXPECTED: str = (
    "c1cd8a658bd940f9eef5e3372839e037fcd330bbf8f7ced7c9b6b76bd09162ac"
)
"""Expected SHA256 of the bundled BraiinsOS SSH .tar.gz package.

See module docstring + the fail-closed check in
`_verify_package_sha256` / `_extract_package`. Operators who legitimately
need to swap the bundled package must update this constant in the source
tree and rebuild the wheel — there is no env-var or flag override.
"""

# Remote staging directory on the miner.  /tmp is tmpfs on stock S9
# and has ~28 MB free — the package is ~33 MB compressed but we extract
# individual files rather than the whole archive.
_REMOTE_STAGING = "/tmp/braiins_install"

# Files that must be present inside the SSH package for a valid install.
_REQUIRED_FIRMWARE_FILES = frozenset({
    "stage1.sh",
    "boot.bin",
    "fit.itb",
    "u-boot.img",
    "uboot_env.bin",
    "uboot_env.config",
    "system.bit.gz",
    "stage2.tgz",
    "CONTROL",
})

_REQUIRED_SYSTEM_FILES = frozenset({
    "fw_printenv",
    "ld-musl-armhf.so.1",
})

# Supported miner models (as validated by BraiinsOS stage1.sh).
_SUPPORTED_MODELS = {"Antminer S9", "Antminer S9i", "Antminer S9j", "Antminer R4"}

# Exact /proc/mtd discriminators in the SHA-pinned 22.08 package's CONTROL.
# MD5 selects that vendor layout; it does not authenticate firmware or a unit.
_PACKAGE_MTD_LAYOUT_MD5 = frozenset({
    "8bc020c6db888c7e8062fbbd4a6fb2a6",
    "dbed76afa7bff618ddea25b0c4ba69a7",
})

# Stock S9 dropbear has a ~2048 byte command buffer limit.
# Keep individual SSH commands well under this.
_CMD_BUFFER_LIMIT = 1800


# --- Data types ---

# Progress callback: (percent 0-100, message)
ProgressCallback = Callable[[int, str], None]


@dataclass
class BraiinsInstallResult:
    """Result of a BraiinsOS SSH installation attempt.

    Attributes:
        success: Whether the install completed and reboot was initiated.
        log: Combined stdout/stderr output from the installer.
        error: Human-readable error description if success is False.
        reboot_sent: Whether a reboot command was successfully sent.
            True means the miner should be rebooting into BraiinsOS.
            The caller should wait 5-10 minutes for both reboot stages
            to complete before attempting the DCENT_OS install.
    """
    success: bool
    log: str = ""
    error: str = ""
    reboot_sent: bool = False


@dataclass
class _PackageContents:
    """Extracted file map from the BraiinsOS SSH .tar.gz package.

    Keys are the bare filenames (e.g. "stage1.sh"), values are the
    raw bytes. Organised into firmware and system buckets matching the
    package directory layout.
    """
    firmware: dict[str, bytes] = field(default_factory=dict)
    system: dict[str, bytes] = field(default_factory=dict)


class BraiinsPackageHashMismatch(ValueError):
    """Raised when a bundled BraiinsOS .tar.gz fails the SHA256 pin.

    Carries the fail-closed envelope fields so callers can surface the
    proof_ladder_state="local_artifact_only" verdict to the operator
    without touching the network or the target. Mirrors the
    ``SOURCE_HASH_MISMATCH`` pattern in ``core/vnish_sd_builder.py``:
    when the donor/bundled artifact does not match its canonical pin,
    we refuse to use it AT ALL — no auto-redownload, no warn-and-proceed.
    """

    def __init__(
        self,
        path: Path,
        expected: str,
        actual: str,
    ) -> None:
        self.path = path
        self.expected = expected
        self.actual = actual
        self.proof_ladder_state = "local_artifact_only"
        message = (
            f"FAIL-CLOSED: BraiinsOS SSH package at {path} failed the "
            f"SHA256 pin. The bundled .tar.gz appears tampered or swapped. "
            f"expected={expected} actual={actual}. No SSH contact, no "
            f"NAND write attempted. Investigate the install machine "
            f"(supply-chain, on-disk corruption, or operator swap) before "
            f"re-running. The pin lives in "
            f"dcent_toolbox.core.braiins_installer.BRAIINS_PACKAGE_SHA256_EXPECTED; "
            f"override requires a source edit + wheel rebuild, never a flag."
        )
        super().__init__(message)


def _sha256_file(path: Path) -> str:
    """Stream-hash a file and return the lowercase hex SHA256.

    Streams in 1 MiB chunks so the ~33 MB package never lands in
    memory twice; the in-memory extraction (`_extract_package`) reuses
    the same path right after this returns, so the OS page cache is
    already warm.
    """
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_package_sha256(package_path: Path) -> None:
    """Verify the bundled package matches the canonical SHA256 pin.

    Fail-closed. NEVER auto-redownload. NEVER warn-and-proceed. If the
    constant ``BRAIINS_PACKAGE_SHA256_EXPECTED`` is empty (left as a
    TODO sentinel during a future bundle refresh), raise NotImplementedError
    so a stale TODO cannot silently disable the gate.
    """
    expected = (BRAIINS_PACKAGE_SHA256_EXPECTED or "").strip().lower()
    if not expected:
        # Defensive: a future package-bundle refresh that forgets to
        # repopulate the pin MUST fail loudly. NEVER fall through.
        raise NotImplementedError(
            "BRAIINS_PACKAGE_SHA256_EXPECTED is empty — the bundled "
            "BraiinsOS package SHA256 pin has not been set. Refusing "
            "to proceed without an artifact integrity check."
        )
    actual = _sha256_file(package_path).lower()
    if actual != expected:
        raise BraiinsPackageHashMismatch(
            path=package_path,
            expected=expected,
            actual=actual,
        )


# --- Package location helpers ---

def _package_cache_dir() -> Path:
    """Local cache directory for the download-on-demand BraiinsOS package.

    The toolbox no longer bundles the 34 MB upstream blob in the repo /
    wheel (it is third-party Braiins Systems S.A. firmware). Instead the
    install path downloads it on demand (SHA-pinned, fail-closed) into a
    per-user cache so subsequent installs reuse it. Honors
    ``DCENT_CACHE_DIR`` for tests / sandboxed environments, else falls back
    to the platform user-cache dir.
    """
    override = os.environ.get("DCENT_CACHE_DIR")
    if override:
        return Path(override) / "braiins"
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    else:
        root = Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache"))
    return root / "dcent-toolbox" / "braiins"


def find_bundled_package() -> Path | None:
    """Locate a local BraiinsOS SSH package — placed or previously downloaded.

    Searches the project's ``packages/`` directory (source checkouts or an
    operator-placed package) and the download-on-demand cache dir
    (populated by :func:`download_package`). The toolbox no longer ships
    the blob, so a fresh install finds nothing here and
    :func:`resolve_package_path` downloads it on demand.

    Returns:
        Path to the .tar.gz file, or None if not present locally.
    """
    here = Path(__file__).resolve()
    filenames = [BRAIINS_PACKAGE_FILENAME, BRAIINS_PACKAGE_FILENAME_FULL]
    search_dirs: list[Path] = []
    for ancestor in [here.parent, *here.parents]:
        pkg_dir = ancestor / "packages"
        if pkg_dir.is_dir():
            search_dirs.append(pkg_dir)
    search_dirs.append(_package_cache_dir())
    for d in search_dirs:
        if not d.is_dir():
            continue
        for fn in filenames:
            candidate = d / fn
            if candidate.is_file():
                return candidate
        matches = sorted(d.glob("braiins-os_am1-s9_ssh_*.tar.gz"))
        if matches:
            return matches[-1]
    return None


def download_package(progress: "ProgressCallback | None" = None) -> Path:
    """Download the upstream BraiinsOS SSH package on demand and cache it.

    Streams the upstream Braiins Systems S.A. release from
    ``BRAIINS_PACKAGE_URL`` into :func:`_package_cache_dir`, then verifies
    it against ``BRAIINS_PACKAGE_SHA256_EXPECTED``. FAIL-CLOSED: a hash
    mismatch removes the untrusted file and raises
    :class:`BraiinsPackageHashMismatch`; a network/HTTP/disk error removes
    the partial file and raises ``RuntimeError``. The verified artifact is
    cached so later installs reuse it (see :func:`find_bundled_package`).

    Replaces the previous "NEVER auto-redownload" stance (the blob is no
    longer bundled) — but the SHA pin is still enforced on every fetched
    byte, so a tampered/swapped upstream is rejected exactly as a tampered
    bundled package was.
    """
    import httpx  # core dependency; imported lazily so non-install paths stay light

    cache_dir = _package_cache_dir()
    cache_dir.mkdir(parents=True, exist_ok=True)
    dest = cache_dir / BRAIINS_PACKAGE_FILENAME_FULL
    tmp = cache_dir / (BRAIINS_PACKAGE_FILENAME_FULL + ".part")
    if progress:
        progress(0, "Downloading BraiinsOS boot components (one-time, SHA-pinned)")
    try:
        with httpx.stream(
            "GET", BRAIINS_PACKAGE_URL, follow_redirects=True, timeout=120.0
        ) as resp:
            resp.raise_for_status()
            total = int(resp.headers.get("Content-Length") or 0)
            got = 0
            with tmp.open("wb") as f:
                for chunk in resp.iter_bytes(chunk_size=1024 * 256):
                    f.write(chunk)
                    got += len(chunk)
                    if progress and total:
                        pct = min(99, int(got * 100 / total))
                        progress(pct, f"Downloading BraiinsOS package {got // (1024 * 1024)} MB")
    except Exception as exc:  # network / HTTP / disk
        try:
            tmp.unlink()
        except OSError:
            pass
        raise RuntimeError(
            f"Failed to download the BraiinsOS SSH package from {BRAIINS_PACKAGE_URL}: {exc}. "
            f"Place {BRAIINS_PACKAGE_FILENAME_FULL} manually in the packages/ directory or the "
            f"cache dir ({cache_dir}) and retry."
        ) from exc
    # FAIL-CLOSED SHA verify on the freshly downloaded artifact — same pin as
    # a bundled package. A mismatch removes the untrusted file and raises.
    try:
        _verify_package_sha256(tmp)
    except BraiinsPackageHashMismatch:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    tmp.replace(dest)
    if progress:
        progress(100, "BraiinsOS package downloaded + SHA256-verified")
    return dest


def resolve_package_path(
    path: str | Path | None = None,
    progress: "ProgressCallback | None" = None,
) -> Path:
    """Resolve the BraiinsOS package path — explicit, cached, or downloaded.

    Args:
        path: Explicit path to the package. If None, searches the packages/
              dir + download cache, then downloads on demand (SHA-pinned).
        progress: Optional progress callback forwarded to the download.

    Returns:
        Resolved path to the (verified) package file.

    Raises:
        FileNotFoundError: If no local package exists and the download fails.
        BraiinsPackageHashMismatch: If a downloaded package fails the SHA pin
            (fail-closed; the untrusted file is removed).
    """
    if path is not None:
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f"BraiinsOS package not found: {p}")
        return p

    bundled = find_bundled_package()
    if bundled is not None:
        return bundled

    # Not present locally → download on demand (SHA-pinned, fail-closed).
    try:
        return download_package(progress=progress)
    except BraiinsPackageHashMismatch:
        raise  # security event — propagate the fail-closed verdict
    except Exception as exc:
        raise FileNotFoundError(
            f"BraiinsOS SSH package not found locally and download failed: {exc} "
            f"Place {BRAIINS_PACKAGE_FILENAME_FULL} in the packages/ directory or pass it "
            f"explicitly: install_braiins(ip, pw, package_path='...')."
        ) from exc


# --- Package extraction ---

def _extract_package(package_path: Path) -> _PackageContents:
    """Extract the BraiinsOS SSH package into memory.

    Reads the tar.gz archive and separates files into firmware/ and
    system/ buckets. Validates that all required files are present.

    Args:
        package_path: Path to the .tar.gz package.

    Returns:
        Extracted package contents.

    Raises:
        BraiinsPackageHashMismatch: If the on-disk file's SHA256 does not
            match the canonical pin (``BRAIINS_PACKAGE_SHA256_EXPECTED``).
            Carries a ``proof_ladder_state="local_artifact_only"`` field
            for the CLI/TUI error envelope.
        ValueError: If required files are missing from the package.
    """
    # ── Fail-closed SHA256 pin check ──────────────────────────────────
    # MUST happen before any tarfile read — a tampered tar header could
    # otherwise drive `tarfile.open` into unexpected branches. Mirrors the
    # SOURCE_HASH_MISMATCH gate in core/vnish_sd_builder.py:803-825.
    _verify_package_sha256(package_path)

    contents = _PackageContents()

    with tarfile.open(str(package_path), "r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue

            # Normalise path separators and split into components
            parts = Path(member.name).parts
            if len(parts) < 2:
                continue

            # The package has a top-level directory (e.g.
            # "braiins-os_am1-s9_ssh_22.08.1-plus/") containing
            # firmware/ and system/ subdirectories.
            # Find the firmware/ or system/ component anywhere in the path.
            filename = parts[-1]
            parent_dir = parts[-2] if len(parts) >= 2 else ""

            f = tar.extractfile(member)
            if f is None:
                continue
            data = f.read()

            if parent_dir == "firmware":
                contents.firmware[filename] = data
            elif parent_dir == "system":
                contents.system[filename] = data

    # Validate required files
    missing_firmware = _REQUIRED_FIRMWARE_FILES - set(contents.firmware.keys())
    if missing_firmware:
        raise ValueError(
            f"BraiinsOS package is missing firmware files: {', '.join(sorted(missing_firmware))}"
        )

    missing_system = _REQUIRED_SYSTEM_FILES - set(contents.system.keys())
    if missing_system:
        raise ValueError(
            f"BraiinsOS package is missing system files: {', '.join(sorted(missing_system))}"
        )

    return contents


# --- Pre-flight validation ---

async def _preflight_check(session: SSHSession) -> tuple[bool, str, str]:
    """Validate that the miner is a stock S9 suitable for BraiinsOS install.

    Checks:
      - Control board type is XILINX (Zynq)
      - Miner model is S9/S9i/S9j/R4
      - Exact NAND layout admitted by the pinned package (partition count is diagnostic)
      - Sufficient /tmp space for staging

    Returns:
        (ok, hwid, error_message). hwid is empty string if not retrievable.
    """
    # Upload a small preflight script to avoid dropbear's command buffer limit.
    # The script collects all needed info in a single execution.
    preflight_script = """\
#!/bin/sh
echo "CTRL_BD=$(cat /usr/bin/ctrl_bd 2>/dev/null || echo UNKNOWN)"
echo "MODEL=$(cat /tmp/sysinfo/board_name 2>/dev/null || echo UNKNOWN)"
echo "PACKAGE_MODEL=$(sed -n '2p' /usr/bin/compile_time 2>/dev/null)"
echo "MTD_COUNT=$(cat /proc/mtd 2>/dev/null | grep -c '^mtd')"
echo "MTD_LAYOUT=$(cat /proc/mtd 2>/dev/null | md5sum 2>/dev/null | awk '{print $1}')"
echo "TMP_FREE=$(df /tmp 2>/dev/null | awk 'NR==2{print $4}')"
echo "HWID=$(cat /tmp/sysinfo/board_name 2>/dev/null || echo '')"

# Try to get hardware version from cgminer config
if [ -f /config/cgminer.conf ]; then
    echo "CGMINER_CONF=yes"
else
    echo "CGMINER_CONF=no"
fi
"""

    try:
        await session.upload_bytes(
            preflight_script.encode("utf-8"),
            f"{_REMOTE_STAGING}/preflight.sh",
            mode=0o755,
        )
        exit_code, output = await session.exec_command(
            f"sh {_REMOTE_STAGING}/preflight.sh",
            timeout=15.0,
        )
    except Exception as e:
        return False, "", f"Preflight check failed: {e}"

    if exit_code != 0:
        return False, "", f"Preflight script exited with code {exit_code}"

    # Parse output
    info: dict[str, str] = {}
    for line in output.strip().splitlines():
        if "=" in line:
            key, _, val = line.partition("=")
            info[key.strip()] = val.strip()

    ctrl_bd = info.get("CTRL_BD", "UNKNOWN")
    board_model = info.get("MODEL", "UNKNOWN")
    # Match the identity source read by the pinned package's CONTROL. A stock
    # board/display label can differ; retain it for known-family conflicts and
    # fall back to it when older firmware lacks compile_time.
    model = info.get("PACKAGE_MODEL") or board_model
    hwid = info.get("HWID", "")

    try:
        mtd_count = int(info.get("MTD_COUNT") or "0")
    except ValueError:
        return False, hwid, "Preflight parse error: MTD_COUNT is not numeric — miner output may be malformed"

    try:
        tmp_free_kb = int(info.get("TMP_FREE") or "0")
    except ValueError:
        return False, hwid, "Preflight parse error: TMP_FREE is not numeric — miner output may be malformed"

    # Validate control board
    if ctrl_bd != "XILINX":
        return False, hwid, (
            f"Unsupported control board: {ctrl_bd}. "
            f"BraiinsOS SSH install only supports XILINX (Zynq) boards."
        )

    # Validate model
    # This package is for the four named classic models. S9 SE/S9k also
    # report XILINX, so substring matching would admit the wrong boot family.
    model_key = " ".join(model.casefold().split())
    board_key = " ".join(board_model.casefold().split())
    c43_targets = {"s9se": "am1-s9se", "s9k": "am1-s9k"}
    board_token = board_key.partition(" (")[0].removeprefix("antminer ")
    board_token = board_token.replace(" ", "").replace("-", "").replace("_", "")
    model_token = model_key.partition(" (")[0].removeprefix("antminer ")
    model_token = model_token.replace(" ", "").replace("-", "").replace("_", "")
    c43_target = c43_targets.get(board_token) or c43_targets.get(model_token)
    supported_names = {name.casefold() for name in _SUPPORTED_MODELS}
    package_name = model_key if model_key.startswith("antminer ") else f"antminer {model_key}"
    # The pinned 22.08 CONTROL also accepts this S9-only version form.
    # Capacity suffixes and similarly named S9-family SKUs are not included.
    model_ok = c43_target is None and (
        package_name in supported_names or (
            package_name.startswith("antminer s9 (vnish ") and package_name.endswith(")")
        )
    )
    if not model_ok:
        model_label = board_model if board_token in c43_targets else model
        guidance = (
            " Review a matching DCENT_OS native C43 SD image with "
            f"'dcent sdcard c43 prepare --board-target {c43_target} --image <image>'."
            if c43_target else ""
        )
        return False, hwid, (
            f"Unsupported miner model for this classic S9 SSH package: {model_label}. "
            f"Supported models: {', '.join(sorted(_SUPPORTED_MODELS))}.{guidance}"
        )

    # Refuse before _stage_files copies package helpers into global paths.
    # CONTROL repeats this check; count alone cannot identify its accepted layouts.
    if info.get("MTD_LAYOUT", "") not in _PACKAGE_MTD_LAYOUT_MD5:
        native_target = {"antminer s9i": "am1-s9i", "antminer s9j": "am1-s9j"}.get(package_name)
        guidance = (
            " Review a matching DCENT_OS native SD image without creating files with "
            f"'dcent sdcard native prepare --board-target {native_target} --image <image>'."
            if native_target else " Review the native SD routes with 'dcent sdcard --help'."
        )
        return False, hwid, (
            "This NAND layout is not admitted by the classic S9 SSH package; "
            "package helper staging was refused." + guidance
        )

    # Keep count as a diagnostic observation after exact package-layout
    # admission (adversarial campaign F-03 audit, 2026-11-03): the exact
    # MTD-layout MD5 admission above is the hard gate; this count warning
    # stays deliberately ADVISORY — after an exact admitted layout, a high
    # partition count suggests an already-migrated unit, which is guidance
    # ("use dcent install directly"), never a model/layout mismatch waved
    # through.
    if mtd_count > 5:
        log.warning(
            f"Miner has {mtd_count} MTD partitions — may already have BraiinsOS installed. "
            f"Proceeding anyway, but consider using 'dcent install' directly."
        )

    # Check /tmp space (need ~35 MB for staging)
    if tmp_free_kb > 0 and tmp_free_kb < 30000:
        return False, hwid, (
            f"Insufficient /tmp space: {tmp_free_kb}KB free (need ~35MB). "
            f"Try rebooting the miner to free tmpfs."
        )

    return True, hwid, ""


# --- File staging ---

async def _stage_files(
    session: SSHSession,
    contents: _PackageContents,
    on_progress: ProgressCallback | None = None,
) -> None:
    """Upload all package files to the miner's /tmp staging directory.

    Creates the directory structure expected by stage1.sh:
        /tmp/braiins_install/firmware/  — all firmware files
        /tmp/braiins_install/system/    — system binaries

    Also sets up fw_printenv/fw_setenv symlinks and copies the musl
    dynamic linker to /lib/.

    Args:
        session: Connected SSH session.
        contents: Extracted package contents.
        on_progress: Optional progress callback.
    """

    def _progress(pct: int, msg: str) -> None:
        if on_progress:
            on_progress(pct, msg)

    # Create staging directories
    await session.exec_command(
        f"mkdir -p {_REMOTE_STAGING}/firmware {_REMOTE_STAGING}/system",
        timeout=10.0,
    )

    # Upload firmware files (bulk of the data)
    firmware_files = sorted(contents.firmware.keys())
    total_files = len(firmware_files) + len(contents.system)
    uploaded = 0

    for filename in firmware_files:
        data = contents.firmware[filename]
        size_kb = len(data) // 1024
        _progress(
            15 + int(uploaded / total_files * 50),
            f"Uploading firmware/{filename} ({size_kb}KB)",
        )
        remote_path = f"{_REMOTE_STAGING}/firmware/{filename}"
        await session.upload_bytes(data, remote_path, mode=0o644)
        uploaded += 1

    # Make stage1.sh executable
    await session.exec_command(
        f"chmod +x {_REMOTE_STAGING}/firmware/stage1.sh",
        timeout=5.0,
    )

    # Upload system files
    for filename in sorted(contents.system.keys()):
        data = contents.system[filename]
        size_kb = len(data) // 1024
        _progress(
            15 + int(uploaded / total_files * 50),
            f"Uploading system/{filename} ({size_kb}KB)",
        )
        remote_path = f"{_REMOTE_STAGING}/system/{filename}"
        mode = 0o755 if filename in ("fw_printenv", "sftp-server") else 0o644
        await session.upload_bytes(data, remote_path, mode=mode)
        uploaded += 1

    # Install system prerequisites that stage1.sh expects:
    #   1. fw_printenv -> /usr/local/bin/fw_printenv (+ symlink fw_setenv)
    #   2. ld-musl-armhf.so.1 -> /lib/ (dynamic linker for musl binaries)
    _progress(68, "Installing system prerequisites")

    prereq_script = f"""\
#!/bin/sh
# Install fw_printenv and musl linker for BraiinsOS stage1.sh
mkdir -p /usr/local/bin
cp {_REMOTE_STAGING}/system/fw_printenv /usr/local/bin/fw_printenv
chmod +x /usr/local/bin/fw_printenv
ln -sf /usr/local/bin/fw_printenv /usr/local/bin/fw_setenv
cp {_REMOTE_STAGING}/system/ld-musl-armhf.so.1 /lib/ld-musl-armhf.so.1
chmod +x /lib/ld-musl-armhf.so.1
# Verify fw_printenv works
/usr/local/bin/fw_printenv 2>/dev/null
echo "PREREQ_EXIT=$?"
"""
    await session.upload_bytes(
        prereq_script.encode("utf-8"),
        f"{_REMOTE_STAGING}/prereq.sh",
        mode=0o755,
    )
    exit_code, output = await session.exec_command(
        f"sh {_REMOTE_STAGING}/prereq.sh",
        timeout=15.0,
    )
    if exit_code != 0:
        raise RuntimeError(
            f"Failed to install system prerequisites (exit {exit_code}): {output}"
        )

    log.debug(f"Staged {total_files} files to {_REMOTE_STAGING}")


# --- Main install function ---

async def install_braiins(
    ip: str,
    password: str,
    package_path: str | Path | None = None,
    dry_run: bool = False,
    on_progress: ProgressCallback | None = None,
) -> BraiinsInstallResult:
    """Install BraiinsOS on a stock Antminer S9 via the SSH package.

    This is the full pipeline: connect, validate, upload, run stage1.sh,
    and trigger reboot. After reboot, BraiinsOS performs a two-stage boot
    (initial boot + stage2 NAND setup + second reboot) that takes 5-10
    minutes to complete.

    The caller should wait for BraiinsOS to come up before proceeding
    with the DCENT_OS installation.

    Args:
        ip: Miner IP address.
        password: SSH root password (stock S9 default is "root" or "admin").
        package_path: Path to the BraiinsOS SSH .tar.gz package.
            If None, searches for the bundled package in packages/.
        dry_run: If True, upload files and validate but do not flash NAND
            or reboot. Useful for testing connectivity and staging.
        on_progress: Optional callback ``(percent, message)`` for UI updates.
            Percent ranges from 0 to 100.

    Returns:
        BraiinsInstallResult with success status, log output, and error info.

    Raises:
        FileNotFoundError: If the BraiinsOS package cannot be found.
        ValueError: If the package is invalid or missing required files.

    Example::

        result = await install_braiins(
            "192.168.1.100",
            password="root",
            on_progress=lambda pct, msg: print(f"[{pct}%] {msg}"),
        )
        if result.success:
            print("BraiinsOS installed — wait 5-10 min for two-stage boot")
        else:
            print(f"Failed: {result.error}")
    """
    start_time = time.time()
    collected_log: list[str] = []

    def _progress(pct: int, msg: str) -> None:
        collected_log.append(f"[{pct}%] {msg}")
        if on_progress:
            on_progress(pct, msg)

    def _log_line(line: str) -> None:
        collected_log.append(line)

    # ── Step 1: Resolve and extract the package ────────────────────────
    _progress(0, "Resolving BraiinsOS package")
    try:
        resolved_path = resolve_package_path(package_path, progress=_progress)
    except BraiinsPackageHashMismatch as e:
        # Fail-closed: a downloaded package failed the SHA pin (untrusted,
        # already removed). No SSH/NAND contact happened — preserve the
        # proof_ladder_state=local_artifact_only verdict for automation.
        return BraiinsInstallResult(
            success=False,
            error=f"[proof_ladder_state=local_artifact_only] {e}",
        )
    except FileNotFoundError as e:
        return BraiinsInstallResult(success=False, error=str(e))

    _progress(2, f"Extracting {resolved_path.name}")
    try:
        contents = await asyncio.to_thread(_extract_package, resolved_path)
    except BraiinsPackageHashMismatch as e:
        # Fail-closed: bundled .tar.gz did not match the canonical
        # SHA256 pin. No SSH/NAND contact was attempted. Surface a
        # message that preserves proof_ladder_state=local_artifact_only
        # so downstream automation reading the error can route this
        # correctly (not a transient SSH/NAND failure — investigate
        # the install machine).
        return BraiinsInstallResult(
            success=False,
            error=f"[proof_ladder_state=local_artifact_only] {e}",
        )
    except (ValueError, tarfile.TarError, OSError) as e:
        return BraiinsInstallResult(
            success=False,
            error=f"Failed to extract BraiinsOS package: {e}",
        )

    firmware_size_mb = sum(len(v) for v in contents.firmware.values()) / (1024 * 1024)
    system_size_mb = sum(len(v) for v in contents.system.values()) / (1024 * 1024)
    _progress(5, f"Package OK: {len(contents.firmware)} firmware files ({firmware_size_mb:.1f}MB), "
                  f"{len(contents.system)} system files ({system_size_mb:.1f}MB)")

    # ── Step 2: Connect via SSH ────────────────────────────────────────
    _progress(8, f"Connecting to {ip} via SSH")
    session: SSHSession | None = None
    try:
        # Try with provided password, then fall back to stock defaults
        passwords_to_try = [password]
        if password not in ("root", "admin"):
            passwords_to_try.extend(["root", "admin"])

        for pwd in passwords_to_try:
            try:
                session = SSHSession(ip, user="root", password=pwd)
                await session.connect()
                _progress(10, f"SSH connected (password: {'***' if pwd else '(empty)'})")
                break
            except Exception:
                if session:
                    session.close()
                    session = None
                continue

        if session is None:
            return BraiinsInstallResult(
                success=False,
                error=(
                    f"SSH connection to {ip} failed with all credentials. "
                    f"Verify the miner has SSH enabled and the password is correct."
                ),
            )

        # ── Step 3: Create staging directory and run preflight ─────────
        _progress(11, "Creating staging directory")
        await session.exec_command(f"mkdir -p {_REMOTE_STAGING}", timeout=10.0)

        _progress(12, "Running preflight checks")
        ok, hwid, preflight_error = await _preflight_check(session)
        if not ok:
            return BraiinsInstallResult(
                success=False,
                log="\n".join(collected_log),
                error=preflight_error,
            )
        _progress(14, f"Preflight OK (HWID: {hwid or 'unknown'})")

        # ── Step 4: Upload all files ───────────────────────────────────
        _progress(15, "Staging package files on miner")
        try:
            await _stage_files(session, contents, on_progress=on_progress)
        except Exception as e:
            return BraiinsInstallResult(
                success=False,
                log="\n".join(collected_log),
                error=f"File staging failed: {e}",
            )

        # ── Step 5: Run stage1.sh ─────────────────────────────────────
        #
        # stage1.sh args (positional):
        #   $1 = HWID (hardware ID string)
        #   $2 = pool_user (BraiinsOS pool username, empty = skip)
        #   $3 = psu_power_limit (watts, empty = default)
        #   $4 = keep_net_config ("yes" or "no")
        #   $5 = keep_hostname ("yes" or "no")
        #   $6 = keep_pools ("cond" = conditional, "yes" = always, "no" = never)
        #   $7 = auto_upgrade ("yes" or "no")
        #   $8 = dry_run ("yes" or "no")
        dry_run_arg = "yes" if dry_run else "no"

        stage1_cmd = (
            f"cd {_REMOTE_STAGING}/firmware && "
            f"sh stage1.sh "
            f"'{hwid}' "       # $1: HWID
            f"'' "             # $2: pool_user (empty = don't configure)
            f"'' "             # $3: psu_power_limit (empty = default)
            f"'yes' "          # $4: keep_net_config — CRITICAL: preserve IP
            f"'yes' "          # $5: keep_hostname
            f"'yes' "          # $6: keep_pools — preserve existing pool config
            f"'no' "           # $7: auto_upgrade — don't auto-upgrade BraiinsOS
            f"'{dry_run_arg}'" # $8: dry_run
        )

        if dry_run:
            _progress(70, "DRY RUN: executing stage1.sh (no NAND writes)")
        else:
            _progress(70, "Executing stage1.sh (flashing NAND — do not power off!)")

        log.info(
            f"Running BraiinsOS stage1.sh on {ip} "
            f"(dry_run={dry_run}, keep_net=yes, keep_pools=yes)"
        )

        # Execute with streaming to capture progress in real time.
        # stage1.sh takes 1-3 minutes depending on NAND speed.
        exit_code, stage1_output = await session.exec_streaming(
            stage1_cmd,
            on_line=_log_line,
            timeout=600.0,
        )

        collected_log.append(f"--- stage1.sh exit code: {exit_code} ---")

        if exit_code != 0:
            # Check for known error patterns in the output
            error_detail = _parse_stage1_error(stage1_output)
            return BraiinsInstallResult(
                success=False,
                log="\n".join(collected_log),
                error=(
                    f"stage1.sh failed (exit code {exit_code})"
                    f"{': ' + error_detail if error_detail else ''}"
                ),
            )

        if dry_run:
            _progress(100, "DRY RUN complete — no changes were made to NAND")
            return BraiinsInstallResult(
                success=True,
                log="\n".join(collected_log),
                reboot_sent=False,
            )

        # ── Step 6: Trigger reboot ─────────────────────────────────────
        _progress(90, "stage1.sh completed — triggering reboot")

        # Stock S9 does not have 'reboot' in PATH.
        # Use kill -15 1 (SIGTERM to init) which is universally available.
        reboot_sent = False
        try:
            # Try 'reboot' first (works on some stock firmware versions)
            exit_code, _ = await session.exec_command("reboot", timeout=5.0)
            if exit_code == 0:
                reboot_sent = True
        except Exception:
            pass

        if not reboot_sent:
            try:
                # Fallback: SIGTERM to init (PID 1) — always works on stock S9
                await session.exec_command("kill -15 1", timeout=5.0)
                reboot_sent = True
            except Exception as e:
                # Connection dropped after kill -15 1 — init shutdown typically
                # causes this. Treat as probable success, but the caller MUST
                # verify BraiinsOS came up via wait_for_braiins_boot(); a broken
                # SSH session (crash, network reset) produces the same exception.
                log.debug(f"Reboot command may have succeeded (SSH dropped: {e})")
                reboot_sent = True

        if reboot_sent:
            _progress(95, "Reboot initiated — BraiinsOS will perform two-stage boot (5-10 min)")
        else:
            _progress(95, "WARNING: Could not send reboot — manually power cycle the miner")

        elapsed = time.time() - start_time
        _progress(100, f"Install complete in {elapsed:.0f}s — awaiting BraiinsOS first boot")

        return BraiinsInstallResult(
            success=True,
            log="\n".join(collected_log),
            reboot_sent=reboot_sent,
        )

    except Exception as e:
        return BraiinsInstallResult(
            success=False,
            log="\n".join(collected_log),
            error=f"Unexpected error: {e}",
        )
    finally:
        if session:
            session.close()


# --- Helpers ---

def _parse_stage1_error(output: str) -> str:
    """Extract a meaningful error message from stage1.sh output.

    BraiinsOS stage1.sh prints specific error messages for common
    failure modes. This function extracts the most relevant one.
    """
    # Known error patterns from BraiinsOS stage1.sh
    error_patterns = [
        ("is not supported", "Unsupported miner model"),
        ("NAND error", "NAND flash error — possible hardware failure"),
        ("mtd", "MTD partition error — NAND layout may be corrupted"),
        ("cannot find", "Missing required file in staging directory"),
        ("not enough space", "Insufficient storage space"),
        ("ctrl_bd", "Control board validation failed — not a XILINX board"),
        ("hash mismatch", "Firmware integrity check failed"),
        ("fw_printenv", "fw_printenv not available — prerequisite setup failed"),
        ("Permission denied", "Permission denied — check SSH credentials"),
    ]

    output_lower = output.lower()
    for pattern, description in error_patterns:
        if pattern.lower() in output_lower:
            return description

    # Return last non-empty line as fallback
    lines = [line.strip() for line in output.strip().splitlines() if line.strip()]
    if lines:
        return lines[-1][:200]

    return ""


async def wait_for_braiins_boot(
    ip: str,
    timeout: float = 600.0,
    poll_interval: float = 15.0,
    on_progress: ProgressCallback | None = None,
    password: str | None = None,
) -> bool:
    """Wait for BraiinsOS to complete its two-stage boot after install.

    BraiinsOS first boot involves:
      1. Initial boot from freshly flashed NAND
      2. stage2 setup (unpacking, NAND optimization)
      3. Automatic second reboot
      4. Final boot into operational BraiinsOS

    This function polls SSH until BraiinsOS responds, or the timeout
    expires.

    Args:
        ip: Miner IP address.
        timeout: Maximum time to wait in seconds (default 10 min).
        poll_interval: Seconds between SSH connection attempts.
        on_progress: Optional progress callback.
        password: SSH root password to try. If None, tries "" then "root"
            (covers the BraiinsOS default of empty root password and
            operators who preserved a non-default credential from install).

    Returns:
        True if BraiinsOS is up and responding, False if timeout expired.
    """
    passwords_to_try = [password] if password is not None else ["", "root"]
    start = time.time()
    attempt = 0

    while (time.time() - start) < timeout:
        attempt += 1
        elapsed = time.time() - start
        pct = min(95, int(elapsed / timeout * 100))

        if on_progress:
            on_progress(pct, f"Waiting for BraiinsOS boot ({elapsed:.0f}s / {timeout:.0f}s)")

        try:
            connected = False
            session = None
            for pwd in passwords_to_try:
                try:
                    session = SSHSession(ip, user="root", password=pwd, timeout=10.0)
                    await session.connect()
                    connected = True
                    break
                except Exception:
                    if session:
                        session.close()
                    session = None
            if not connected or session is None:
                await asyncio.sleep(poll_interval)
                continue
            try:
                exit_code, output = await session.exec_command(
                    "cat /etc/bos_version 2>/dev/null || echo UNKNOWN",
                    timeout=10.0,
                )
                if exit_code == 0 and "UNKNOWN" not in output:
                    if on_progress:
                        on_progress(100, f"BraiinsOS is up: {output.strip()}")
                    return True
            finally:
                session.close()
        except Exception:
            pass

        await asyncio.sleep(poll_interval)

    return False
