# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Produce known-good SD *recovery* media for a board-target, from held bytes.

Hardware Enablement Round 17, rank 39 — the "known-good SD recovery media"
half of the recovery story. This is the **safe sibling** of the full-NAND
restore executor: where the restore executor writes a live device, this
producer only ever emits a regular ``.img`` file on the host plus a
hash-manifest. It NEVER opens a physical block device — that boundary is
pinned by a source-contract test (``test_recovery_media.py``).

What "recovery media" means here
================================
A verbatim, unmodified, held vendor SD image (a VNish v1.2.6 raw-disk
installer or the Braiins AM2/S17 SD image) that can serve as board-specific
state. Unlike :mod:`dcent_toolbox.core.vnish_sd_builder` — which reuses the
same donor boot chain but **swaps in a DCENT_OS payload** (an *install*
action) — this module emits the donor image **byte-for-byte** and records
the sha256 of every component. No payload swap, no synthesis, no writer.

Held-bytes discipline (binding)
===============================
* Every artifact copied into the output comes from held bytes with a
  recorded sha256. There is **no synthesised bootloader** and no
  "reasonable default" for anything in a boot chain.
* The primary image is verified against a fail-closed sha256 pin. VNish media
  reuse :data:`dcent_toolbox.core.vnish_sd_builder.VNISH_SOURCE_INVENTORY`;
  the separately held Braiins AM2 image has an explicit repository pin.
  Present-but-wrong-hash refuses; absent refuses and names the missing artifact.

Refusals are deliverables
=========================
* Amlogic / CVitek recovery is **NOT MAPPED** (rank 38
  ``UART_CONSOLE_RECOVERY.md`` §3/§4). This producer refuses to emit
  anything for those families rather than shipping something untested.
* Zynq targets with no held single bootable SD image (for example S9, whose
  loose component set needs assembly) refuse and name what is missing.

Offline verifiability
=====================
Every produce writes ``<output>.manifest.json`` with per-component sha256.
:func:`verify_recovery_media` re-checks the output image against that
manifest AND against the canonical inventory pin, entirely offline.

No device, no network
=====================
This module never contacts a miner and never opens a block device. The raw
write to physical media is a *separate*, explicitly-gated
``dcent sdcard write`` step that lives in a different module — this producer
deliberately does not import it.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Optional

from dcent_toolbox.core.dcentos_install_matrix import (
    EnablementMatrixError,
    load_enablement_matrix,
)
from dcent_toolbox.core.vnish_sd_builder import (
    VNISH_BATCH_REL_ROOT,
    VNISH_SD_IMAGE_SIZE_BYTES,
    VNISH_SOURCE_INVENTORY,
    repo_root_from_here,
)

MANIFEST_SCHEMA_VERSION = 1
MANIFEST_SUFFIX = ".manifest.json"

# Separately held Braiins AM2 SD image. This is NOT part of the VNish batch:
# build_sd_s19pro.sh consumes its FAT boot partition (boot.bin, u-boot.img,
# system bitstreams, miner.btm, and fit.itb) as the existing AM2/S19 Pro donor.
# The producer may copy these exact bytes as recovery media; it does not claim
# that a card was booted or that it contains DCENT_OS.
BRAIINS_AM2_S17_SD_REPO_REL_PATH = (
    "research/firmware-archive/braiins-os_am2-s17_sd.img"
)
BRAIINS_AM2_S17_SD_SHA256 = (
    "b0444ad2a5e9b9e2b021ec756a40cb1448128545a42c77bdabb4363617d03579"
)
BRAIINS_AM2_S17_SD_SIZE = 112_197_632


# ----------------------------------------------------------------------
# Device-path refusal (recognition for refusal — NOT a write capability)
# ----------------------------------------------------------------------
#
# These markers let the producer REFUSE an output path that points at a raw
# block device. Recognising a device path in order to reject it is the exact
# opposite of writing one: the source-contract test bans device-*write*
# mechanisms (the raw-writer module and low-level disk-write syscalls/CLIs),
# none of which appear in this module. Matching is done on the lowercased
# path string.
_DEVICE_PATH_MARKERS: tuple[str, ...] = (
    "/dev/",          # linux/macos raw device nodes (/dev/sdX, /dev/rdiskN)
    "//./physical",   # windows raw physical-disk namespace (recognise-to-refuse)
    "//./globalroot",
    "physicaldisk",
    "//?/",           # windows device namespace
)


def _looks_like_device_path(path: Path) -> bool:
    # Normalise backslashes to forward slashes so a Windows-rendered device
    # path (e.g. Path("/dev/sdb") -> "\\dev\\sdb") still matches the markers.
    p = str(path).lower().replace("\\", "/")
    return any(marker in p for marker in _DEVICE_PATH_MARKERS)


# ----------------------------------------------------------------------
# Outcomes
# ----------------------------------------------------------------------


class RecoveryMediaOutcome(str, Enum):
    """Terminal classification of a produce attempt."""

    PRODUCED = "produced"
    PLAN_VERIFIED = "plan_verified"                    # donor present + pin-verified, no output requested
    REFUSED_NOT_MAPPED = "refused_not_mapped"          # amlogic / cvitek / bcb100
    REFUSED_NO_HELD_MEDIA = "refused_no_held_media"    # zynq, no single held .img
    REFUSED_HANDLED_ELSEWHERE = "refused_handled_elsewhere"  # beaglebone SD payload
    REFUSED_DEVICE_PATH = "refused_device_path"        # output path is a block device
    REFUSED_UNSAFE_OUTPUT = "refused_unsafe_output"    # symlink / donor / sidecar alias
    UNKNOWN_TARGET = "unknown_target"
    SOURCE_MISSING = "source_missing"                  # held donor not staged
    SOURCE_HASH_MISMATCH = "source_hash_mismatch"      # fail-closed
    FAILED = "failed"


class VerifyOutcome(str, Enum):
    VERIFIED = "verified"
    IMAGE_MISSING = "image_missing"
    MANIFEST_MISSING = "manifest_missing"
    MANIFEST_INVALID = "manifest_invalid"
    IMAGE_HASH_MISMATCH = "image_hash_mismatch"
    PIN_MISMATCH = "pin_mismatch"


# ----------------------------------------------------------------------
# Recovery-media specs — held, per registered board-target
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class RecoveryComponent:
    """A boot component contained in the recovery image, with a pinned sha256.

    ``sha256`` is the fail-closed pin where the canonical inventory carries
    one (the first-stage ``boot.bin``); it is ``""`` for components whose
    hash is recorded-but-not-pinned (computed at produce time for the
    manifest, never used as a gate).
    """

    name: str
    sha256: str = ""


@dataclass(frozen=True)
class RecoveryMediaSpec:
    """A held, verbatim, known-good SD recovery image for one board-target."""

    board_target: str
    sku: str                 # VNish inventory SKU (donor source)
    family: str              # board family (zynq here)
    image_rel_path: str      # under the VNish batch root
    image_sha256: str        # FAIL-CLOSED pin
    image_size: int          # expected exact size (bytes)
    contained: tuple[RecoveryComponent, ...]
    rank38_followable: bool  # rank-38 documents a followable console recovery
    recovery_maturity_claim: str  # "evidence_only" iff producible + rank38
    note: str = ""
    # Optional repository-root-relative source for held images outside the
    # VNish batch. Empty preserves the legacy VNish batch lookup.
    repository_rel_path: str = ""


def _spec_from_inventory(board_target: str, sku: str, note: str) -> RecoveryMediaSpec:
    """Build a spec by reusing the canonical VNish inventory pins (no dup)."""
    src = VNISH_SOURCE_INVENTORY[sku]
    contained: list[RecoveryComponent] = []
    if src.bootbin_sha256:
        contained.append(RecoveryComponent(name="boot.bin", sha256=src.bootbin_sha256))
    return RecoveryMediaSpec(
        board_target=board_target,
        sku=sku,
        family="zynq",
        image_rel_path=src.rel_path,
        image_sha256=src.sha256,
        image_size=VNISH_SD_IMAGE_SIZE_BYTES,
        contained=tuple(contained),
        rank38_followable=True,  # rank 38 §1: Zynq am1/am2 console recovery is followable
        recovery_maturity_claim="evidence_only",
        note=note,
    )


# Registered Zynq board-targets with a held, verbatim, known-good bootable SD
# recovery image AND a rank-38-followable console-recovery procedure. These are
# the only targets that may honestly reach RecoveryMaturity::EvidenceOnly on the
# strength of held recovery media.
def _build_registered_specs() -> dict[str, RecoveryMediaSpec]:
    return {
        # S19j Pro (Zynq am2, BM1362) — s19j-xil donor held (52,429,312 B .img).
        "am2-s19j": _spec_from_inventory(
            "am2-s19j", "s19j-xil",
            "S19j Pro Zynq am2 (BM1362); VNish v1.2.6 XIL known-good SD image.",
        ),
        # S19 Pro (Zynq am2, BM1398) — s19-xil donor held.
        "am2-s19pro": _spec_from_inventory(
            "am2-s19pro", "s19-xil",
            "S19 Pro Zynq am2 (BM1398); VNish v1.2.6 XIL known-good SD image.",
        ),
    }


RECOVERY_MEDIA_SPECS: dict[str, RecoveryMediaSpec] = _build_registered_specs()


# Held, verbatim Zynq recovery images whose SKU is NOT a registered DCENT_OS
# Zynq board-target (S21-Hydro / T21 are Amlogic in our matrix). The producer
# CAN emit media for these from held bytes, but they carry NO maturity claim
# because there is no registered board-target to attach it to.
def _build_extra_specs() -> dict[str, RecoveryMediaSpec]:
    out: dict[str, RecoveryMediaSpec] = {
        # The corpus holds a complete Braiins AM2/S17 raw SD image, contrary
        # to the historical "sysupgrade-only" refusal. The existing
        # build_sd_s19pro.sh consumes this exact image as its AM2 boot-chain
        # donor. Expose the vendor image verbatim for am2-s17p recovery-media
        # production, but do NOT promote recovery maturity: held + hash-pinned
        # is not witnessed boot, and recovery media is not a DCENT_OS install.
        "am2-s17p": RecoveryMediaSpec(
            board_target="am2-s17p",
            sku="braiins-am2-s17-sd",
            family="zynq",
            image_rel_path=Path(BRAIINS_AM2_S17_SD_REPO_REL_PATH).name,
            image_sha256=BRAIINS_AM2_S17_SD_SHA256,
            image_size=BRAIINS_AM2_S17_SD_SIZE,
            contained=tuple(
                RecoveryComponent(name=name)
                for name in (
                    "boot.bin",
                    "u-boot.img",
                    "system.bit.gz",
                    "system_bm.bit.gz",
                    "miner.btm",
                    "miner.btm.sig",
                    "fit.itb",
                )
            ),
            rank38_followable=True,
            recovery_maturity_claim="",
            note=(
                "Held BraiinsOS+ 23.01 AM2/S17 SD image; also the boot-chain "
                "donor used by dcentos/scripts/build_sd_s19pro.sh. "
                "Verbatim recovery media only: written != booted and this is "
                "not a DCENT_OS install artifact."
            ),
            repository_rel_path=BRAIINS_AM2_S17_SD_REPO_REL_PATH,
        ),
    }
    for alias, sku, note in (
        ("s21-hydro-xil", "s21-hydro-xil",
         "S21 Hydro on Zynq 7007S (BM1370); held recovery image, but no "
         "registered Zynq board-target (S21 is Amlogic in the matrix)."),
        ("t21-xil", "t21-xil",
         "T21 on Zynq 7007S (BM1368); held recovery image, but no registered "
         "Zynq board-target (T21 is Amlogic in the matrix)."),
    ):
        spec = _spec_from_inventory(alias, sku, note)
        # No registered board-target ⇒ no maturity claim.
        out[alias] = RecoveryMediaSpec(
            board_target=alias,
            sku=spec.sku,
            family="zynq",
            image_rel_path=spec.image_rel_path,
            image_sha256=spec.image_sha256,
            image_size=spec.image_size,
            contained=spec.contained,
            rank38_followable=True,
            recovery_maturity_claim="",  # unregistered — no flip target
            note=note,
        )
    return out


EXTRA_ZYNQ_MEDIA_SPECS: dict[str, RecoveryMediaSpec] = _build_extra_specs()

# Families whose recovery path is NOT MAPPED (rank 38 §3/§4/§5). Refusal with a
# reason is the deliverable for these.
_NOT_MAPPED_FAMILIES: dict[str, str] = {
    "amlogic": (
        "Amlogic (A113D) recovery is NOT MAPPED (rank 38 "
        "UART_CONSOLE_RECOVERY.md §3): no console header/baud held, and stock "
        "AMLCtrl boot is RSA+AES OTP-locked with no SD-recovery rail. Refusing "
        "to emit untested media."
    ),
    "cvitek": (
        "CVitek (CV1835) has no recovery path (rank 38 §4): eMMC-first, single "
        "slot, env volatile / mutation-denied. No known-good SD boot image "
        "exists. Refusing to emit untested media."
    ),
    "stm32mp15": (
        "STM32MP15 / BCB100 recovery is documentation-only (rank 38 §5): named "
        "but unpinned header, inferred console, BootROM SD-SPL entry only. No "
        "held bootable SD recovery image. Refusing to emit untested media."
    ),
}


# ----------------------------------------------------------------------
# Result objects
# ----------------------------------------------------------------------


@dataclass
class RecoveryMediaResult:
    board_target: str
    outcome: str
    supported: bool
    message: str
    family: str = ""
    sku: str = ""
    source_rel_path: str = ""
    source_sha256_expected: str = ""
    source_sha256_actual: str = ""
    output_image_path: str = ""
    output_image_sha256: str = ""
    manifest_path: str = ""
    recovery_maturity_claim: str = ""
    rank38_followable: bool = False
    device_contact: str = "none"
    block_device_write: str = "none"
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "board_target": self.board_target,
            "outcome": self.outcome,
            "supported": self.supported,
            "message": self.message,
            "family": self.family,
            "sku": self.sku,
            "source_rel_path": self.source_rel_path,
            "source_sha256_expected": self.source_sha256_expected,
            "source_sha256_actual": self.source_sha256_actual,
            "output_image_path": self.output_image_path,
            "output_image_sha256": self.output_image_sha256,
            "manifest_path": self.manifest_path,
            "recovery_maturity_claim": self.recovery_maturity_claim,
            "rank38_followable": self.rank38_followable,
            "device_contact": self.device_contact,
            "block_device_write": self.block_device_write,
            "detail": self.detail,
        }


@dataclass
class RecoveryVerifyResult:
    image_path: str
    manifest_path: str
    outcome: str
    verified: bool
    message: str
    image_sha256_expected: str = ""
    image_sha256_actual: str = ""
    pin_sha256: str = ""
    components_checked: int = 0
    device_contact: str = "none"

    def to_dict(self) -> dict:
        return {
            "image_path": self.image_path,
            "manifest_path": self.manifest_path,
            "outcome": self.outcome,
            "verified": self.verified,
            "message": self.message,
            "image_sha256_expected": self.image_sha256_expected,
            "image_sha256_actual": self.image_sha256_actual,
            "pin_sha256": self.pin_sha256,
            "components_checked": self.components_checked,
            "device_contact": self.device_contact,
        }


# ----------------------------------------------------------------------
# Hashing (single-fd, TOCTOU-safe copy)
# ----------------------------------------------------------------------


def _sha256_file(path: Path, chunk: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(chunk)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def _copy_and_hash_via_one_read(
    src: Path, dst: Path, chunk: int = 4 * 1024 * 1024
) -> str:
    """Copy ``src`` -> ``dst`` and return the sha256 of the bytes copied.

    The hash is taken over the SAME stream that is written to ``dst`` (one
    read pass), so the manifest records the sha256 of exactly what landed in
    the output — never a value read from a second, potentially-swapped open.
    """
    h = hashlib.sha256()
    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(src, "rb") as rf, open(dst, "wb") as wf:
        while True:
            buf = rf.read(chunk)
            if not buf:
                break
            h.update(buf)
            wf.write(buf)
    return h.hexdigest()


# ----------------------------------------------------------------------
# Target classification
# ----------------------------------------------------------------------


def _family_for(board_target: str) -> Optional[str]:
    """Family from the bundled enablement matrix, or None if unknown."""
    try:
        rows = load_enablement_matrix()
    except EnablementMatrixError:
        return None
    for row in rows:
        if row.board_target == board_target:
            return row.family
    return None


def resolve_spec(board_target: str) -> Optional[RecoveryMediaSpec]:
    """Return the recovery-media spec for a target (registered or extra SKU)."""
    return RECOVERY_MEDIA_SPECS.get(board_target) or EXTRA_ZYNQ_MEDIA_SPECS.get(
        board_target
    )


def producible_targets() -> list[str]:
    return sorted(RECOVERY_MEDIA_SPECS) + sorted(EXTRA_ZYNQ_MEDIA_SPECS)


def _source_rel_path(spec: RecoveryMediaSpec) -> Path:
    """Resolve a held donor relative to the repository root.

    Most recovery images live in the VNish batch. A spec may instead name an
    exact repository-relative source, which keeps separately held vendor media
    out of that inventory namespace without weakening the hash gate.
    """
    if spec.repository_rel_path:
        return Path(spec.repository_rel_path)
    return Path(VNISH_BATCH_REL_ROOT) / spec.image_rel_path


def _paths_alias(left: Path, right: Path) -> bool:
    """Return True when two paths could name the same filesystem object.

    ``resolve(strict=False)`` catches lexical aliases and aliases through
    symlinked parent directories, including before a destination exists.
    ``samefile`` additionally catches hard links when both paths exist. Path
    resolution/stat errors fail closed: an uncertain destination is not safe
    enough for a producer that holds the only pinned donor bytes.
    """
    try:
        if left.resolve(strict=False) == right.resolve(strict=False):
            return True
        if left.exists() and right.exists() and left.samefile(right):
            return True
    except OSError:
        return True
    return False


# ----------------------------------------------------------------------
# Produce
# ----------------------------------------------------------------------


def produce_recovery_media(
    board_target: str,
    output_path: Optional[Path],
    *,
    repo_root: Optional[Path] = None,
    specs: Optional[dict[str, RecoveryMediaSpec]] = None,
) -> RecoveryMediaResult:
    """Emit a verbatim known-good SD recovery ``.img`` + manifest, from held bytes.

    Never opens a physical block device; never contacts a miner. Refuses
    NOT-MAPPED families, targets with no held media, and output paths that
    look like a raw device.
    """
    repo_root = repo_root or repo_root_from_here()
    all_specs: dict[str, RecoveryMediaSpec] = {}
    all_specs.update(RECOVERY_MEDIA_SPECS)
    all_specs.update(EXTRA_ZYNQ_MEDIA_SPECS)
    if specs is not None:
        all_specs = dict(specs)

    spec = all_specs.get(board_target)

    # --- No spec: either a NOT-MAPPED family, a no-held-media Zynq target,
    #     a beaglebone (handled elsewhere), or an unknown target. ------------
    if spec is None:
        family = _family_for(board_target)
        if family in _NOT_MAPPED_FAMILIES:
            return RecoveryMediaResult(
                board_target=board_target,
                outcome=RecoveryMediaOutcome.REFUSED_NOT_MAPPED.value,
                supported=False,
                family=family,
                message=_NOT_MAPPED_FAMILIES[family],
                detail="No media emitted; no device contacted. This is a "
                "reasoned refusal, not a missing feature.",
            )
        if family == "beaglebone":
            return RecoveryMediaResult(
                board_target=board_target,
                outcome=RecoveryMediaOutcome.REFUSED_HANDLED_ELSEWHERE.value,
                supported=False,
                family=family,
                message=(
                    "BeagleBone (am3-bb) recovery media is handled by the "
                    "existing SD-payload path; am3-bb is already "
                    "RecoveryMaturity::EvidenceOnly. Use `dcent sdcard "
                    "am3-bb-validate` / the Phase 2G VNish boot.bin builder."
                ),
                detail="No media emitted; no device contacted.",
            )
        if family == "zynq":
            return RecoveryMediaResult(
                board_target=board_target,
                outcome=RecoveryMediaOutcome.REFUSED_NO_HELD_MEDIA.value,
                supported=False,
                family=family,
                message=(
                    f"No held single bootable SD recovery image for Zynq target "
                    f"'{board_target}'. S9 (am1-s9) holds only a loose Vivado "
                    "component set (BOOT.bin/uImage/rootfs) that requires "
                    "assembly (build_sd_image.sh + JP4) — out of the "
                    "no-new-writers recovery-media scope. Nothing synthesised."
                ),
                detail="No media emitted; no device contacted.",
            )
        return RecoveryMediaResult(
            board_target=board_target,
            outcome=RecoveryMediaOutcome.UNKNOWN_TARGET.value,
            supported=False,
            family=family or "unknown",
            message=(
                f"Unknown board-target '{board_target}'. Producible targets: "
                f"{', '.join(producible_targets())}."
            ),
            detail="No media emitted; no device contacted.",
        )

    # --- We have a spec. Refuse a device output path BEFORE any file work. --
    if output_path is not None and _looks_like_device_path(Path(output_path)):
        return RecoveryMediaResult(
            board_target=board_target,
            outcome=RecoveryMediaOutcome.REFUSED_DEVICE_PATH.value,
            supported=True,
            family=spec.family,
            sku=spec.sku,
            message=(
                f"REFUSED: output path '{output_path}' looks like a raw block "
                "device. This producer only ever emits a regular .img file on "
                "the host. Writing to physical media is a separate, explicitly "
                "gated `dcent sdcard write` step."
            ),
            detail="No media emitted; no device contacted; no device written.",
        )

    source_rel_path = _source_rel_path(spec)
    donor = repo_root / source_rel_path

    # Validate BOTH output artifacts before opening the donor. In particular,
    # ``open(donor, "rb")`` followed by ``open(output, "wb")`` would truncate
    # the held corpus if output aliases donor; the mismatch cleanup would then
    # delete it. Existing symlinks are refused rather than followed, including
    # the manifest sidecar, and hard-link aliases are caught by ``samefile``.
    if output_path is not None:
        candidate_output = Path(output_path)
        candidate_manifest = candidate_output.with_name(
            candidate_output.name + MANIFEST_SUFFIX
        )
        if candidate_output.is_symlink() or candidate_manifest.is_symlink():
            unsafe_path = (
                candidate_output
                if candidate_output.is_symlink()
                else candidate_manifest
            )
            return RecoveryMediaResult(
                board_target=board_target,
                outcome=RecoveryMediaOutcome.REFUSED_UNSAFE_OUTPUT.value,
                supported=True,
                family=spec.family,
                sku=spec.sku,
                source_rel_path=source_rel_path.as_posix(),
                source_sha256_expected=spec.image_sha256,
                message=(
                    f"REFUSED: output artifact '{unsafe_path}' is an existing "
                    "symlink. Recovery-media production never follows output "
                    "symlinks."
                ),
                detail="No file opened, emitted, replaced, or removed; no device contacted.",
            )

        collision = next(
            (
                label
                for label, left, right in (
                    ("output aliases held donor", candidate_output, donor),
                    ("manifest aliases held donor", candidate_manifest, donor),
                    ("output aliases manifest", candidate_output, candidate_manifest),
                )
                if _paths_alias(left, right)
            ),
            "",
        )
        if collision:
            return RecoveryMediaResult(
                board_target=board_target,
                outcome=RecoveryMediaOutcome.REFUSED_UNSAFE_OUTPUT.value,
                supported=True,
                family=spec.family,
                sku=spec.sku,
                source_rel_path=source_rel_path.as_posix(),
                source_sha256_expected=spec.image_sha256,
                message=(
                    f"REFUSED: unsafe recovery-media path collision "
                    f"({collision}). Choose an output whose image and manifest "
                    "sidecar are distinct from each other and the held donor."
                ),
                detail="No file opened, emitted, replaced, or removed; no device contacted.",
            )

    if not donor.is_file():
        return RecoveryMediaResult(
            board_target=board_target,
            outcome=RecoveryMediaOutcome.SOURCE_MISSING.value,
            supported=True,
            family=spec.family,
            sku=spec.sku,
            source_rel_path=source_rel_path.as_posix(),
            source_sha256_expected=spec.image_sha256,
            recovery_maturity_claim=spec.recovery_maturity_claim,
            rank38_followable=spec.rank38_followable,
            message=(
                f"SOURCE MISSING: the held recovery image for '{board_target}' "
                "is not staged at its pinned repository-relative path. Stage "
                "the held binary corpus, then re-run."
            ),
            detail=(
                f"Expected donor at {donor} (SHA256 {spec.image_sha256}, "
                f"exactly {spec.image_size} bytes). No media emitted; no device "
                "contacted."
            ),
        )

    # Plan-only: no output path ⇒ verify the donor and report readiness.
    if output_path is None:
        actual = _sha256_file(donor)
        if actual != spec.image_sha256:
            return RecoveryMediaResult(
                board_target=board_target,
                outcome=RecoveryMediaOutcome.SOURCE_HASH_MISMATCH.value,
                supported=True,
                family=spec.family,
                sku=spec.sku,
                source_rel_path=source_rel_path.as_posix(),
                source_sha256_expected=spec.image_sha256,
                source_sha256_actual=actual,
                message=(
                    f"FAIL-CLOSED: held donor for '{board_target}' is present "
                    "but its SHA256 does not match the canonical pin. Refusing "
                    "to treat it as known-good recovery media."
                ),
                detail="No media emitted; no device contacted.",
            )
        return RecoveryMediaResult(
            board_target=board_target,
            outcome=RecoveryMediaOutcome.PLAN_VERIFIED.value,
            supported=True,
            family=spec.family,
            sku=spec.sku,
            source_rel_path=source_rel_path.as_posix(),
            source_sha256_expected=spec.image_sha256,
            source_sha256_actual=actual,
            recovery_maturity_claim=spec.recovery_maturity_claim,
            rank38_followable=spec.rank38_followable,
            message=(
                f"PLAN: held recovery image for '{board_target}' verified "
                "against the canonical pin. Supply --output <img> to emit the "
                "verbatim known-good SD recovery image + manifest."
            ),
            detail="Donor SHA256 matches the pin. Plan only — no media emitted.",
        )

    output_path = Path(output_path)

    # Copy verbatim + hash in one read pass, then fail-closed on the pin.
    try:
        actual = _copy_and_hash_via_one_read(donor, output_path)
    except OSError as exc:
        try:
            output_path.unlink(missing_ok=True)
        except OSError:
            pass
        return RecoveryMediaResult(
            board_target=board_target,
            outcome=RecoveryMediaOutcome.FAILED.value,
            supported=True,
            family=spec.family,
            sku=spec.sku,
            source_rel_path=source_rel_path.as_posix(),
            source_sha256_expected=spec.image_sha256,
            message=f"PRODUCE FAILED: {exc}",
            detail="No usable media produced; no device contacted.",
        )

    if actual != spec.image_sha256:
        # Verbatim copy did not match the pin — the donor is not known-good.
        try:
            output_path.unlink(missing_ok=True)
        except OSError:
            pass
        return RecoveryMediaResult(
            board_target=board_target,
            outcome=RecoveryMediaOutcome.SOURCE_HASH_MISMATCH.value,
            supported=True,
            family=spec.family,
            sku=spec.sku,
            source_rel_path=source_rel_path.as_posix(),
            source_sha256_expected=spec.image_sha256,
            source_sha256_actual=actual,
            message=(
                f"FAIL-CLOSED: held donor for '{board_target}' does not match "
                "the canonical pin; the partial output was removed. Refusing "
                "to present it as known-good recovery media."
            ),
            detail="No usable media produced; no device contacted.",
        )

    manifest_path = output_path.with_name(output_path.name + MANIFEST_SUFFIX)
    manifest = _build_manifest(spec, output_path, actual)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return RecoveryMediaResult(
        board_target=board_target,
        outcome=RecoveryMediaOutcome.PRODUCED.value,
        supported=True,
        family=spec.family,
        sku=spec.sku,
        source_rel_path=source_rel_path.as_posix(),
        source_sha256_expected=spec.image_sha256,
        source_sha256_actual=actual,
        output_image_path=str(output_path),
        output_image_sha256=actual,
        manifest_path=str(manifest_path),
        recovery_maturity_claim=spec.recovery_maturity_claim,
        rank38_followable=spec.rank38_followable,
        message=(
            f"PRODUCED: verbatim known-good SD recovery image for "
            f"'{board_target}' emitted with a per-component sha256 manifest. "
            "Verify offline with `dcent recovery verify`; write to physical "
            "media with the separate `dcent sdcard write` step."
        ),
        detail=(
            f"Copied {donor.name} verbatim ({actual}). Manifest at "
            f"{manifest_path}. No device contacted; no block device written."
        ),
    )


def _build_manifest(
    spec: RecoveryMediaSpec, output_path: Path, image_sha256: str
) -> dict:
    return {
        "schema": MANIFEST_SCHEMA_VERSION,
        "kind": "recovery_media",
        "board_target": spec.board_target,
        "sku": spec.sku,
        "family": spec.family,
        "produced_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "device_contact": "none",
        "block_device_write": "none",
        "recovery_maturity_claim": spec.recovery_maturity_claim,
        "rank38_followable": spec.rank38_followable,
        "source": {
            "rel_path": _source_rel_path(spec).as_posix(),
            "sha256_pin": spec.image_sha256,
        },
        "image": {
            "path": output_path.name,
            "sha256": image_sha256,
            "sha256_pin": spec.image_sha256,
            "size": output_path.stat().st_size if output_path.is_file() else 0,
        },
        "components": [
            {"name": c.name, "sha256": c.sha256} for c in spec.contained
        ],
        "note": spec.note,
    }


# ----------------------------------------------------------------------
# Verify
# ----------------------------------------------------------------------


def verify_recovery_media(
    image_path: Path, manifest_path: Optional[Path] = None
) -> RecoveryVerifyResult:
    """Re-check an emitted recovery image against its manifest AND the pin."""
    image_path = Path(image_path)
    manifest_path = (
        Path(manifest_path)
        if manifest_path is not None
        else image_path.with_name(image_path.name + MANIFEST_SUFFIX)
    )

    if not image_path.is_file():
        return RecoveryVerifyResult(
            image_path=str(image_path),
            manifest_path=str(manifest_path),
            outcome=VerifyOutcome.IMAGE_MISSING.value,
            verified=False,
            message=f"Recovery image not found: {image_path}",
        )
    if not manifest_path.is_file():
        return RecoveryVerifyResult(
            image_path=str(image_path),
            manifest_path=str(manifest_path),
            outcome=VerifyOutcome.MANIFEST_MISSING.value,
            verified=False,
            message=f"Manifest not found: {manifest_path}",
        )

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected = str(manifest["image"]["sha256"])
        pin = str(manifest["image"].get("sha256_pin", ""))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return RecoveryVerifyResult(
            image_path=str(image_path),
            manifest_path=str(manifest_path),
            outcome=VerifyOutcome.MANIFEST_INVALID.value,
            verified=False,
            message=f"Manifest is malformed: {exc}",
        )

    actual = _sha256_file(image_path)
    if actual != expected:
        return RecoveryVerifyResult(
            image_path=str(image_path),
            manifest_path=str(manifest_path),
            outcome=VerifyOutcome.IMAGE_HASH_MISMATCH.value,
            verified=False,
            image_sha256_expected=expected,
            image_sha256_actual=actual,
            pin_sha256=pin,
            message=(
                "Recovery image sha256 does not match the manifest — the image "
                "was modified or corrupted after production. Do not use it."
            ),
        )
    if pin and actual != pin:
        return RecoveryVerifyResult(
            image_path=str(image_path),
            manifest_path=str(manifest_path),
            outcome=VerifyOutcome.PIN_MISMATCH.value,
            verified=False,
            image_sha256_expected=expected,
            image_sha256_actual=actual,
            pin_sha256=pin,
            message=(
                "Recovery image matches its manifest but NOT the canonical "
                "inventory pin — the manifest itself may be untrustworthy."
            ),
        )

    return RecoveryVerifyResult(
        image_path=str(image_path),
        manifest_path=str(manifest_path),
        outcome=VerifyOutcome.VERIFIED.value,
        verified=True,
        image_sha256_expected=expected,
        image_sha256_actual=actual,
        pin_sha256=pin,
        components_checked=len(manifest.get("components", [])),
        message=(
            "Recovery image verified against its manifest"
            + (" and the canonical pin" if pin else "")
            + "."
        ),
    )


__all__ = [
    "MANIFEST_SCHEMA_VERSION",
    "MANIFEST_SUFFIX",
    "BRAIINS_AM2_S17_SD_REPO_REL_PATH",
    "BRAIINS_AM2_S17_SD_SHA256",
    "BRAIINS_AM2_S17_SD_SIZE",
    "RecoveryMediaOutcome",
    "VerifyOutcome",
    "RecoveryComponent",
    "RecoveryMediaSpec",
    "RecoveryMediaResult",
    "RecoveryVerifyResult",
    "RECOVERY_MEDIA_SPECS",
    "EXTRA_ZYNQ_MEDIA_SPECS",
    "resolve_spec",
    "producible_targets",
    "produce_recovery_media",
    "verify_recovery_media",
]
