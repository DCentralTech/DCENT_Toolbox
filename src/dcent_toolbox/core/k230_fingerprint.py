# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, read-only K230 NAND admission fingerprints.

Every K230 board uses the same ``29F1:0230`` USB identity, so VID:PID and
capacity alone cannot attest a selected Avalon model.  This module binds exact
geometry to a small set of immutable NAND windows and compares their SHA-256
digests with held, verified stock donors.  It never erases, writes, reboots, or
returns raw NAND bytes.

The transport sequence is implemented by :meth:`K230Kburn.read_lba` from
Canaan's official ``k230_flash`` C++ source.  The profiles below deliberately
exclude rootfs/app/data because those regions are expected to change during a
DCENT_OS install.  Mutable U-Boot environment is excluded for the same reason.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple

from dcent_toolbox.transport.k230_kburn import (
    DEV_UBOOT,
    MAX_READ_LBA_BYTES,
    MEDIUM_SPI_NAND,
    K230DeviceInfo,
    K230Kburn,
)

FINGERPRINT_SCHEMA = "dcent.k230.nand-fingerprint.v1"
MAX_FINGERPRINT_WINDOWS = 16
MAX_FINGERPRINT_WINDOW_BYTES = 64 * 1024
MAX_FINGERPRINT_TOTAL_BYTES = 256 * 1024

# Canaan's reviewed SPI-NAND loader is the only code allowed to service the
# READ_LBA admission path.  USB mode alone cannot attest an already-running
# loader, so callers must start in BootROM and upload these exact bytes.
TRUSTED_READ_LBA_LOADER_SHA256 = (
    "685215d34c1567e39f919b8dfd462e276c167061293bbce74fcfd62d28bb9c1f"
)


class K230FingerprintError(RuntimeError):
    """A fingerprint plan or device geometry failed closed."""


def load_trusted_read_lba_loader(path: Path) -> bytes:
    """Read ``path`` only when it matches the reviewed READ_LBA loader.

    Keeping this check in the core makes the standalone fingerprint command
    and the destructive flash command share one immutable trust anchor.
    """
    try:
        loader = path.read_bytes()
    except OSError as exc:
        raise K230FingerprintError(f"cannot read SPI-NAND loader {path}: {exc}") from exc
    loader_sha256 = hashlib.sha256(loader).hexdigest()
    if loader_sha256 != TRUSTED_READ_LBA_LOADER_SHA256:
        raise K230FingerprintError(
            f"refusing untrusted SPI-NAND loader {path}: SHA-256 "
            f"{loader_sha256}, expected {TRUSTED_READ_LBA_LOADER_SHA256}"
        )
    return loader


@dataclass(frozen=True)
class K230FingerprintWindow:
    """One immutable, block-aligned NAND window hashed for admission."""

    name: str
    offset: int
    size: int


@dataclass(frozen=True)
class K230FingerprintRevision:
    """One accepted stock donor revision and its exact window hashes."""

    key: str
    donor_sha256: str
    donor_description: str
    window_sha256: Tuple[Tuple[str, str], ...]

    def hashes(self) -> Dict[str, str]:
        return dict(self.window_sha256)


@dataclass(frozen=True)
class K230FingerprintProfile:
    """Model-bound geometry and accepted immutable stock windows."""

    model: str
    display_name: str
    profile_revision: str
    capacity: int
    block_sizes: Tuple[int, ...]
    erase_sizes: Tuple[int, ...]
    windows: Tuple[K230FingerprintWindow, ...]
    accepted_revisions: Tuple[K230FingerprintRevision, ...]


@dataclass(frozen=True)
class K230FingerprintResult:
    """Read-only observation returned by :func:`fingerprint_device`."""

    model: str
    display_name: str
    profile_revision: str
    verdict: str
    accepted_revision: Optional[str]
    fingerprint_sha256: str
    capacity: int
    block_size: int
    erase_size: int
    media_type: int
    bytes_read: int
    windows: Tuple[dict, ...]

    @property
    def accepted(self) -> bool:
        return self.verdict == "accepted_stock_revision"

    def to_dict(self) -> dict:
        return {
            "schema": FINGERPRINT_SCHEMA,
            "model": self.model,
            "display_name": self.display_name,
            "profile_revision": self.profile_revision,
            "verdict": self.verdict,
            "accepted": self.accepted,
            "accepted_revision": self.accepted_revision,
            "fingerprint_sha256": self.fingerprint_sha256,
            "geometry": {
                "capacity": self.capacity,
                "block_size": self.block_size,
                "erase_size": self.erase_size,
                "media_type": self.media_type,
            },
            "bytes_read": self.bytes_read,
            "windows": [dict(window) for window in self.windows],
            "read_only": True,
            "persistent_media_mutated": False,
        }


_NANO3_WINDOWS = (
    K230FingerprintWindow("spl_a", 0x00000000, 0x1000),
    K230FingerprintWindow("spl_b", 0x00080000, 0x1000),
    K230FingerprintWindow("uboot_a", 0x00100000, 0x1000),
    K230FingerprintWindow("uboot_b", 0x00200000, 0x1000),
    K230FingerprintWindow("linux_a", 0x00400000, 0x1000),
    K230FingerprintWindow("linux_b", 0x00C00000, 0x1000),
)

_NANO3S_WINDOWS = (
    K230FingerprintWindow("uboot", 0x00100000, 0x1000),
    K230FingerprintWindow("rtt", 0x00600000, 0x1000),
    K230FingerprintWindow("linux", 0x00A00000, 0x1000),
)

K230_FINGERPRINT_PROFILES: Dict[str, K230FingerprintProfile] = {
    "nano3": K230FingerprintProfile(
        model="nano3",
        display_name="Avalon Nano 3",
        profile_revision="nano3-r1-stock-chain",
        capacity=0x08000000,
        block_sizes=(0x800,),
        erase_sizes=(0x20000,),
        windows=_NANO3_WINDOWS,
        accepted_revisions=(
            K230FingerprintRevision(
                key="heater-nano3-master-b99a2358",
                donor_sha256=("b99a2358592224b07b4ef9428181715d0dd8ed15585044a94d01e8c78fb830be"),
                donor_description=("heater_nano3_master_image.img (held factory recovery master)"),
                window_sha256=(
                    ("spl_a", "6616334456728960caf6028103ee92adf294799b18f352f6a6fff5a1b50196fe"),
                    ("spl_b", "6616334456728960caf6028103ee92adf294799b18f352f6a6fff5a1b50196fe"),
                    ("uboot_a", "02e8888b42318bc02daa998b74e17006eb88c3b45093f5e11ee1fbfe7c47db34"),
                    ("uboot_b", "02e8888b42318bc02daa998b74e17006eb88c3b45093f5e11ee1fbfe7c47db34"),
                    ("linux_a", "45b7c932ec25f7ccf4677dc8aec679b1e2f794761c31dbd1016eb5152832a313"),
                    ("linux_b", "45b7c932ec25f7ccf4677dc8aec679b1e2f794761c31dbd1016eb5152832a313"),
                ),
            ),
        ),
    ),
    "nano3s": K230FingerprintProfile(
        model="nano3s",
        display_name="Avalon Nano 3S",
        profile_revision="nano3s-r1-udisk-fixed-chain",
        capacity=0x10000000,
        block_sizes=(0x800,),
        erase_sizes=(0x20000,),
        windows=_NANO3S_WINDOWS,
        accepted_revisions=(
            K230FingerprintRevision(
                key="udisk-2026040201-9c6d602d",
                donor_sha256=("9c6d602d4cc756c2d27eeaa5807ee80bedac9de855bcd38dedd77ca770a9c9ed"),
                donor_description=("USB_UP.AUP from Avalon Nano 3S Udisk 2026040201"),
                window_sha256=(
                    ("uboot", "0a904dccdccb0b2a454973224d08411a725cc5b041e51ae48681600a2d270471"),
                    ("rtt", "4cfb7ed80113ed9ec2e8d62934fa8aa2444bfdb34d3e38b829de52bfba099c35"),
                    ("linux", "3ff3df4b6db8a0077a31a08ca9686312877632b6e46cbf7f26a69ec50d50e7f8"),
                ),
            ),
        ),
    ),
}


def _profile(model: str) -> K230FingerprintProfile:
    try:
        profile = K230_FINGERPRINT_PROFILES[model]
    except KeyError:
        raise K230FingerprintError(
            f"no evidenced K230 NAND fingerprint profile for model {model!r}; "
            f"available: {sorted(K230_FINGERPRINT_PROFILES)}"
        ) from None
    _validate_profile(profile)
    return profile


def _validate_profile(profile: K230FingerprintProfile) -> None:
    windows = profile.windows
    if not profile.block_sizes or any(size <= 0 for size in profile.block_sizes):
        raise K230FingerprintError(f"profile {profile.model!r} has invalid block-size geometry")
    if not profile.erase_sizes or any(size <= 0 for size in profile.erase_sizes):
        raise K230FingerprintError(f"profile {profile.model!r} has invalid erase-size geometry")
    if not profile.accepted_revisions:
        raise K230FingerprintError(f"profile {profile.model!r} has no accepted stock revisions")
    if not windows or len(windows) > MAX_FINGERPRINT_WINDOWS:
        raise K230FingerprintError(
            f"profile {profile.model!r} has invalid window count {len(windows)}"
        )
    if sum(window.size for window in windows) > MAX_FINGERPRINT_TOTAL_BYTES:
        raise K230FingerprintError(
            f"profile {profile.model!r} exceeds total read cap {MAX_FINGERPRINT_TOTAL_BYTES}"
        )
    names = [window.name for window in windows]
    if len(set(names)) != len(names):
        raise K230FingerprintError(f"profile {profile.model!r} repeats a window name")
    previous_end = -1
    for window in sorted(windows, key=lambda item: item.offset):
        if (
            window.offset < 0
            or window.size <= 0
            or window.size > MAX_FINGERPRINT_WINDOW_BYTES
            or window.size > MAX_READ_LBA_BYTES
            or window.offset + window.size > profile.capacity
        ):
            raise K230FingerprintError(
                f"profile {profile.model!r} window {window.name!r} is out of bounds"
            )
        if any(
            window.offset % block_size or window.size % block_size
            for block_size in profile.block_sizes
        ):
            raise K230FingerprintError(
                f"profile {profile.model!r} window {window.name!r} is not block aligned"
            )
        if window.offset < previous_end:
            raise K230FingerprintError(
                f"profile {profile.model!r} has overlapping fingerprint windows"
            )
        previous_end = window.offset + window.size
    expected_names = set(names)
    for revision in profile.accepted_revisions:
        hashes = revision.hashes()
        if set(hashes) != expected_names:
            raise K230FingerprintError(
                f"revision {revision.key!r} does not cover the profile windows exactly"
            )
        digests = (revision.donor_sha256, *hashes.values())
        if any(
            len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest)
            for digest in digests
        ):
            raise K230FingerprintError(f"revision {revision.key!r} contains a malformed SHA-256")


def plan_fingerprint(model: str) -> dict:
    """Return the pure, no-contact fingerprint plan for ``model``."""
    profile = _profile(model)
    return {
        "schema": FINGERPRINT_SCHEMA,
        "model": profile.model,
        "display_name": profile.display_name,
        "profile_revision": profile.profile_revision,
        "geometry": {
            "capacity": profile.capacity,
            "block_sizes": list(profile.block_sizes),
            "erase_sizes": list(profile.erase_sizes),
            "media_type": MEDIUM_SPI_NAND,
        },
        "windows": [
            {"name": window.name, "offset": window.offset, "size": window.size}
            for window in profile.windows
        ],
        "bytes_to_read": sum(window.size for window in profile.windows),
        "accepted_revisions": [
            {
                "key": revision.key,
                "donor_sha256": revision.donor_sha256,
                "donor_description": revision.donor_description,
            }
            for revision in profile.accepted_revisions
        ],
        "read_only": True,
        "device_contact": "none",
        "persistent_media_mutated": False,
    }


def _validate_geometry(profile: K230FingerprintProfile, info: K230DeviceInfo) -> None:
    failures = []
    if not info.valid:
        failures.append("loader reports medium info invalid")
    if info.media_type != MEDIUM_SPI_NAND:
        failures.append(f"media_type={info.media_type}, expected SPI_NAND={MEDIUM_SPI_NAND}")
    if info.capacity != profile.capacity:
        failures.append(f"capacity={info.capacity:#x}, expected exactly {profile.capacity:#x}")
    if info.block_size not in profile.block_sizes:
        failures.append(f"block_size={info.block_size}, expected one of {profile.block_sizes}")
    if info.erase_size not in profile.erase_sizes:
        failures.append(
            f"erase_size={info.erase_size:#x}, expected one of "
            f"{tuple(hex(value) for value in profile.erase_sizes)}"
        )
    if failures:
        raise K230FingerprintError(
            f"{profile.display_name} geometry mismatch; refusing NAND reads: " + "; ".join(failures)
        )


def _fingerprint_digest(
    profile: K230FingerprintProfile,
    info: K230DeviceInfo,
    observed: Tuple[Tuple[str, int, int, str], ...],
) -> str:
    envelope = {
        "schema": FINGERPRINT_SCHEMA,
        "model": profile.model,
        "profile_revision": profile.profile_revision,
        "geometry": {
            "capacity": info.capacity,
            "block_size": info.block_size,
            "erase_size": info.erase_size,
            "media_type": info.media_type,
        },
        "windows": [
            {"name": name, "offset": offset, "size": size, "sha256": digest}
            for name, offset, size, digest in observed
        ],
    }
    canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def fingerprint_device(
    transport: K230Kburn,
    model: str,
    *,
    on_window: Optional[Callable[[str, int, int], None]] = None,
) -> K230FingerprintResult:
    """Read and classify the bounded NAND fingerprint for an open loader.

    Device contact occurs only when the caller invokes this function.  The
    caller must provide a loader transport whose code identity it trusts; USB
    mode alone cannot attest an already-running loader.  The function performs
    mode/probe/geometry reads, then the profile's bounded READ_LBA windows.  It
    never calls erase, write, or reboot.
    """
    profile = _profile(model)
    if transport.detect_mode() != DEV_UBOOT:
        raise K230FingerprintError(
            "K230 NAND fingerprint requires the volatile storage loader; "
            "device is not in loader mode"
        )
    transport.probe(MEDIUM_SPI_NAND)
    info = transport.get_info()
    _validate_geometry(profile, info)

    observed = []
    observed_hashes: Dict[str, str] = {}
    for window in profile.windows:
        data = transport.read_lba(window.offset, window.size)
        digest = hashlib.sha256(data).hexdigest()
        observed.append((window.name, window.offset, window.size, digest))
        observed_hashes[window.name] = digest
        if on_window is not None:
            on_window(window.name, window.size, sum(item[2] for item in observed))

    accepted_revision = None
    for revision in profile.accepted_revisions:
        if observed_hashes == revision.hashes():
            accepted_revision = revision.key
            break

    windows = tuple(
        {
            "name": name,
            "offset": offset,
            "size": size,
            "sha256": digest,
        }
        for name, offset, size, digest in observed
    )
    return K230FingerprintResult(
        model=profile.model,
        display_name=profile.display_name,
        profile_revision=profile.profile_revision,
        verdict=(
            "accepted_stock_revision"
            if accepted_revision is not None
            else "unknown_nand_fingerprint"
        ),
        accepted_revision=accepted_revision,
        fingerprint_sha256=_fingerprint_digest(profile, info, tuple(observed)),
        capacity=info.capacity,
        block_size=info.block_size,
        erase_size=info.erase_size,
        media_type=info.media_type,
        bytes_read=sum(window.size for window in profile.windows),
        windows=windows,
    )


__all__ = [
    "FINGERPRINT_SCHEMA",
    "MAX_FINGERPRINT_WINDOWS",
    "MAX_FINGERPRINT_WINDOW_BYTES",
    "MAX_FINGERPRINT_TOTAL_BYTES",
    "TRUSTED_READ_LBA_LOADER_SHA256",
    "K230_FINGERPRINT_PROFILES",
    "K230FingerprintError",
    "K230FingerprintWindow",
    "K230FingerprintRevision",
    "K230FingerprintProfile",
    "K230FingerprintResult",
    "plan_fingerprint",
    "fingerprint_device",
    "load_trusted_read_lba_loader",
]
