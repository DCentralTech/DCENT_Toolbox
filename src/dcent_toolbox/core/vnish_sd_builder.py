# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Construct a DCENT_OS-payload-bearing SD image from a VNish v1.2.6 batch image.

Phase 2H (DCENT_OS Preparedness Sweep v2, 2026-05-15).

VNish ships byte-exact, *working* SD installers for nearly every Antminer
SKU x control-board family DCENT_OS targets. The Preparedness Sweep v2
``sd-image-batch.md`` audit proved (5/5 byte-exact predictions) that the
working delta vs our failed DCENT_OS SD builder is the VNish boot
infrastructure — the MBR layout, the custom ``boot.bin`` first-stage at
LBA 1, the ``ANTHILLOS`` FAT16, and the ``go``-jump ``uEnv.txt``.

This module reuses that proven boot infrastructure and *swaps the VNish
payload for a DCENT_OS payload*. It does NOT reverse-engineer or decrypt
anything — it treats the VNish image as a boot-chain donor.

Behaviour per control-board family
==================================
* **xil-class** (S19 / S19j / S21-Hydro / T21 on Zynq 7007S) — ANALYSIS ONLY.
  A pinned donor can be substituted for local reverse engineering, but the
  custom container/XOR and detached-signature contract remains unresolved.
  The resulting file is quarantined and cannot be written by Toolbox.
* **bb-class** (S19j / S19j Pro on TI AM335x) — SUPPORTED via delegation.
  The byte-exact ``boot.bin + go 0x88000000`` flow is owned by the
  Phase 2G builder dcentos/scripts/build_am3_bb_sd_vnish_bootbin_image.sh.
  This module does NOT duplicate that logic; it emits a delegation plan
  pinned to that script's documented contract (see
  ``sd-image-batch.md`` §3.1).
* **aml-class** (S19j+ / S19j Pro / S21 / T21 on Amlogic) — no custom SD
  image is produced here. A named S19k source ZIP's missing public loader
  object can be resolved from the exact complete stock recovery ZIP through
  ``dcent recovery amlogic-vendor --vendor-source``. Complete host inputs do
  not establish custom-payload, board or ROM acceptance.
* **cv1835-class** (S19j Pro etc.) — REFUSED. Cvitek is eMMC-first; the
  VNish CV1835 bundle is a runtime rootfs-overlay swap, not an SD-boot
  installer. Refusal points the operator at the eMMC-lab route.

Fail-closed posture
===================
Every VNish source image is pinned by SHA256 to the canonical manifest
in internal development notes
§7.2. If the source image is present but its hash does not match the
pin, the build *refuses* — we never splice a DCENT_OS payload into an
unverified donor boot chain. If the source image is absent (the batch is
a large binary corpus not committed to the repo), the build returns a
``SOURCE_MISSING`` plan so the operator knows exactly which artifact to
stage and what its expected hash is.

Read-only / no-network scope
============================
This module never contacts a miner, never writes to a block device, and
never decrypts. XIL substitution produces a quarantined local analysis
artifact only; the generic ``sdcard_writer`` refuses its mandatory sidecar.
The VNish container framing is sanity-checked with the existing
``dcent_toolbox.bmu`` helpers where they apply (RSA-2048 ``.sig``
detached-signature size + the U-Boot legacy magic family).
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

# Reused from the BMU verifier: VNish stock detached signatures are
# RSA-2048 == exactly 256 bytes. The audit (H10) flagged every
# FAT-resident artifact carries a paired 256-byte ``.sig``. We assert
# that invariant rather than re-deriving the constant locally.
from dcent_toolbox.bmu.vnish_keys import VNISH_SIG_FILE_LEN

# ----------------------------------------------------------------------
# Canonical constants (sd-image-batch.md derived — fail-closed pins)
# ----------------------------------------------------------------------

#: U-Boot legacy image magic (big-endian) — ``IH_MAGIC``. VNish's
#: ``update.image.gz`` uses the one-nibble-off marker ``0x27053956``
#: (H9). We treat both as the recognised VNish payload-container family.
UBOOT_LEGACY_MAGIC = 0x27051956
VNISH_UPDATE_IMAGE_MAGIC = 0x27053956

#: Canonical 50 MiB / 3-partition VNish SD raw disk image size (H6).
VNISH_SD_IMAGE_SIZE_BYTES = 52_429_312

#: FAT16 P1 starts at LBA 1 (offset 0x200), label ``ANTHILLOS`` (§2.3).
VNISH_P1_LBA = 1
VNISH_P1_LABEL = "ANTHILLOS"

#: The FAT-resident artifact we replace with the DCENT_OS payload.
VNISH_PAYLOAD_FILENAME = "update.image.gz"

#: RSA-2048 detached-signature length, sourced from the BMU verifier so
#: this module and ``dcent verify-bmu`` agree on the invariant.
VNISH_DETACHED_SIG_LEN = VNISH_SIG_FILE_LEN  # 256 (RSA-2048)


class VnishFamily(str, Enum):
    """Control-board family of a VNish SD/NAND batch image."""

    XIL = "xil"          # Zynq 7007S — SUPPORTED (this module builds)
    BB = "bb"            # TI AM335x  — SUPPORTED (delegates to Phase 2G)
    AML = "aml"          # Amlogic — custom boot unqualified; separate host input preparation
    CV1835 = "cv1835"    # Cvitek     — REFUSED (eMMC-first, no SD boot)
    LEGACY = "legacy"    # S9 v3.9 / S17 v2.0.4 — REFUSED (different model)


class BuildOutcome(str, Enum):
    """Terminal classification of a from-vnish build attempt."""

    BUILT = "built"                       # xil image written
    DELEGATED = "delegated"               # bb -> Phase 2G script
    REFUSED_STRUCTURAL = "refused_structural"  # aml / cv1835 / legacy
    SOURCE_MISSING = "source_missing"     # donor not staged locally
    SOURCE_HASH_MISMATCH = "source_hash_mismatch"  # fail-closed
    UNKNOWN_SKU = "unknown_sku"
    PAYLOAD_INVALID = "payload_invalid"
    FAILED = "failed"


@dataclass(frozen=True)
class VnishSourceImage:
    """One row of the sd-image-batch.md inventory (canonical pin)."""

    sku: str
    family: VnishFamily
    chip: str
    #: Relative path under the extraction batch root where the raw
    #: disk image (xil/bb) or SDC-burn dir (aml) / nand tar (cv1835)
    #: is expected. Used only to *locate*, never to fetch.
    rel_path: str
    #: SHA256 of the inner raw .img (xil/bb, §7.2) or the source
    #: archive (aml/cv1835/legacy, §7.1). Fail-closed pin.
    sha256: str
    #: SHA256 of the canonical boot.bin (xil/bb only, §7.3/§7.4).
    #:
    #: ``bootbin_sha256`` is set ONLY for families that ship a
    #: first-stage ``boot.bin`` — i.e. BB (TI AM335x) and XIL (Zynq
    #: 7007S). AML / CV1835 / legacy entries deliberately leave it
    #: ``None`` because no ``boot.bin`` artifact exists for them by
    #: this inventory's named boot.bin contract. Amlogic's separately resolved
    #: stock loader is not this artifact and does not admit payload replacement.
    #: A missing boot.bin pin is not proof of a hardware-wide impossibility.
    bootbin_sha256: Optional[str] = None
    note: str = ""


# Extraction batch root (large binary corpus — typically NOT committed).
VNISH_BATCH_REL_ROOT = "research/extractions/vnish-firmware-2026-05-14-batch"

# Canonical inventory. SHA256 values are the fail-closed pins from
# sd-image-batch.md §7.1 (archives) / §7.2 (inner .img) / §7.3+§7.4
# (boot.bin). XIL/BB pin the inner raw .img; AML/CV/LEGACY pin the
# source archive (no inner raw disk image exists for those).
VNISH_SOURCE_INVENTORY: dict[str, VnishSourceImage] = {
    # --- xil-class (Zynq 7007S) — SUPPORTED -------------------------
    "s19-xil": VnishSourceImage(
        sku="s19-xil",
        family=VnishFamily.XIL,
        chip="BM1398",
        rel_path="s19-xil-v1.2.6/awesome-s19-xil-sd-v1.2.6-install.img",
        sha256="b6fe2c8eb4958c15e8b4d0b39afb7ef82124792fbba4e3ecc6d771d382197868",
        bootbin_sha256="700dcf85832d7b8c41f164f91fa0672bfee8b61e778f497f7c89c12aed19d8d3",
        note="S19 (XIL) — 80 KiB boot.bin, go 0x1000000",
    ),
    "s19j-xil": VnishSourceImage(
        sku="s19j-xil",
        family=VnishFamily.XIL,
        chip="BM1362",
        rel_path="s19j-xil-v1.2.6/awesome-s19j-xil-sd-v1.2.6-install.img",
        sha256="a7ae0f7b2b7c47d0586940cc9701b9b2a44f861381d01dcd31f81c618f5e5a85",
        bootbin_sha256="4c641adbd4f9e6e622c3a0f2ea9d749ec17b2ea6d757a116b9e2a289104e6010",
        note="S19j (XIL)",
    ),
    "s21-hydro-xil": VnishSourceImage(
        sku="s21-hydro-xil",
        family=VnishFamily.XIL,
        chip="BM1370",
        rel_path="s21-hydro-xil-v1.2.6/awesome-s21-hydro-xil-sd-v1.2.6-install.img",
        sha256="f5806a51bdc012ccb8275795da1eef4118c6c84674e7e9648956121ce74b9162",
        bootbin_sha256="ef072eacaef9296e61efc946ab46a6c156ab5a8fb53bbfc47ced71fd3a254363",
        note="S21 Hydro (XIL)",
    ),
    "t21-xil": VnishSourceImage(
        sku="t21-xil",
        family=VnishFamily.XIL,
        chip="BM1368",
        rel_path="t21-xil-v1.2.6/awesome-t21-xil-sd-v1.2.6-install.img",
        sha256="4c15687ff62148d2f7750e7ec2a1ed3d92505e7de9980643546af2a13cd80e45",
        bootbin_sha256="b4afca9c90c4d9fc842c283dc28b2bee70a9a853b554fa2dba34e3c2d9b25b77",
        note="T21 (XIL) — BM1368 registry identity; held VNish recovery donor",
    ),
    # --- bb-class (TI AM335x) — SUPPORTED via Phase 2G delegation ---
    "s19j-bb": VnishSourceImage(
        sku="s19j-bb",
        family=VnishFamily.BB,
        chip="BM1362",
        rel_path="s19j-bb-v1.2.6/awesome-s19j-bb-sd-v1.2.6-install.img",
        sha256="9a2edbb050be3c9dac0c46a6b244a98f75e00f9fd2fa0abc36a627b7993cd397",
        bootbin_sha256="8febd2e25f237f6739085c0746259c48b1901203f45c0e6387a8cecc76b47e18",
        note="S19j (BB) non-Pro — 48 KiB boot.bin, go 0x88000000",
    ),
    "s19jpro-bb": VnishSourceImage(
        sku="s19jpro-bb",
        family=VnishFamily.BB,
        chip="BM1362",
        rel_path="s19jpro-bb-v1.2.6/awesome-s19jpro-bb-sd-v1.2.6-install.img",
        sha256="8a7281771225be9e36f6241126482273f9cc8229190150707cb093192914f28a",
        bootbin_sha256="394bd5271f25dd2a2d9939f2b5b7dd52f763a184a4ca18b9131f2544d9d846ba",
        note="S19j Pro (BB) — PRIORITY lab unit artifact (Phase 2G)",
    ),
    # --- aml-class — custom image not qualified by this builder ----
    "s19j-plus-aml": VnishSourceImage(
        sku="s19j-plus-aml",
        family=VnishFamily.AML,
        chip="BM1362",
        rel_path="s19jplus-aml-v1.2.6/",
        sha256="93dd75a936a8a6b025703a1d4dd7a6dde035fb404ff8770c323c52d20bc8a3a6",
        note="S19j+ (AML) — custom SD image not qualified",
    ),
    "s19jpro-aml": VnishSourceImage(
        sku="s19jpro-aml",
        family=VnishFamily.AML,
        chip="BM1362",
        rel_path="s19jpro-aml-v1.2.6/",
        sha256="7888c97c08fa34aa83bbc0c36b01b84940ef4897462f1ac7c5e30e77dd1bb252",
        note="S19j Pro (AML)",
    ),
    "s21-aml": VnishSourceImage(
        sku="s21-aml",
        family=VnishFamily.AML,
        chip="BM1368",
        rel_path="s21-aml-v1.2.6/",
        sha256="b24730482162990ac131f20969ea48c37da720770c7a82c9445ace53996ca59b",
        note="S21 (AML)",
    ),
    "t21-aml": VnishSourceImage(
        sku="t21-aml",
        family=VnishFamily.AML,
        chip="BM1368",
        rel_path="t21-aml-v1.2.6/",
        sha256="a90c1c9bc85636edbd49f57639c94239a1302d8d5ef0e823eb46795a6f0887c3",
        note="T21 (AML)",
    ),
    # --- cv1835-class (Cvitek) — REFUSED (eMMC-first) ---------------
    "s19jpro-cv": VnishSourceImage(
        sku="s19jpro-cv",
        family=VnishFamily.CV1835,
        chip="BM1362",
        rel_path="s19jpro-cv-nand-v1.2.6/",
        sha256="f469a49eedc43332eb8890326451224a0b197d5b5034150157c9c29f3f2d4387",
        note="S19j Pro (CV1835) — runtime overlay swap, not SD boot",
    ),
    "s21plus-hydro-cv": VnishSourceImage(
        sku="s21plus-hydro-cv",
        family=VnishFamily.CV1835,
        chip="BM1368",
        rel_path="s21plus-hydro-cv-nand-v1.2.7/",
        sha256="7605f7c91b764330025fa2e26102151e97aed4b68c1774f34e7be9be8e8ae6cc",
        note="S21+ Hydro (CV1835) v1.2.7",
    ),
    # --- legacy (different model, REFUSED) --------------------------
    "s9": VnishSourceImage(
        sku="s9",
        family=VnishFamily.LEGACY,
        chip="BM1387",
        rel_path="s9-v3.9/",
        sha256="e73eaa5e8fa214618cca9923a18dc3f67a5a6da8c40aa1c8f71be5ba8419c1cd",
        note="S9 awesome 3.9 — Vivado Zynq BOOT.bin, different boot model",
    ),
    "s17": VnishSourceImage(
        sku="s17",
        family=VnishFamily.LEGACY,
        chip="BM1397",
        rel_path="s17-v2.0.4/",
        sha256="dc5dc0e06c57fc2597c726372eac2078b03c5b176f2a269a56dcc8fcce105d27",
        note="S17 awesome 2.0.4 — sysupgrade payload, no SD boot.bin",
    ),
}

# Common SKU spelling aliases the operator might type.
_SKU_ALIASES: dict[str, str] = {
    "s19jpro-bb-s19jpro": "s19jpro-bb",
    "am3-bb-s19jpro": "s19jpro-bb",
    "am3-bb-s19j": "s19j-bb",
    "s19j-pro-bb": "s19jpro-bb",
    "s19jprobb": "s19jpro-bb",
    "am2-xil-s19": "s19-xil",
    "am2-xil-s19j": "s19j-xil",
    "am2-xil-s21-hydro": "s21-hydro-xil",
    "am2-xil-t21": "t21-xil",
    "s21hydro-xil": "s21-hydro-xil",
    "s19jplus-aml": "s19j-plus-aml",
    "s19j+-aml": "s19j-plus-aml",
    "am3-aml-s19jpro": "s19jpro-aml",
    "am3-aml-s21": "s21-aml",
    "cv1835-s19jpro": "s19jpro-cv",
    "s19jpro-cv1835": "s19jpro-cv",
}

# Phase 2G script contract — referenced, never duplicated.
PHASE_2G_SCRIPT_REL = (
    "projects/dcentos/scripts/build_am3_bb_sd_vnish_bootbin_image.sh"
)


@dataclass
class FromVnishPlan:
    """Result of a ``sdcard install --from-vnish`` attempt.

    This is a *plan + outcome* object. For xil-class with the donor
    staged it may include a quarantined local-analysis artifact path; for
    bb-class it carries the exact Phase 2G delegation command; for
    aml/cv1835 it carries an actionable structural-refusal message and
    the alternate route to use instead.
    """

    sku: str
    resolved_sku: str
    family: str
    outcome: str
    supported: bool
    message: str
    source_rel_path: str = ""
    source_sha256_expected: str = ""
    source_sha256_actual: str = ""
    bootbin_sha256_expected: str = ""
    output_image_path: str = ""
    delegate_command: list[str] = field(default_factory=list)
    alternate_route: str = ""
    device_contact: str = "none"
    block_device_write: str = "none"
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ----------------------------------------------------------------------
# SKU resolution
# ----------------------------------------------------------------------


def normalize_sku(sku: str) -> str:
    """Lowercase + alias-resolve a user-supplied SKU string."""
    key = (sku or "").strip().lower()
    return _SKU_ALIASES.get(key, key)


def resolve_source(sku: str) -> Optional[VnishSourceImage]:
    """Return the inventory row for ``sku`` (alias-aware) or None."""
    return VNISH_SOURCE_INVENTORY.get(normalize_sku(sku))


def list_skus() -> list[VnishSourceImage]:
    """All inventory rows, stable order (xil, bb, aml, cv1835, legacy)."""
    order = {
        VnishFamily.XIL: 0,
        VnishFamily.BB: 1,
        VnishFamily.AML: 2,
        VnishFamily.CV1835: 3,
        VnishFamily.LEGACY: 4,
    }
    return sorted(
        VNISH_SOURCE_INVENTORY.values(),
        key=lambda r: (order[r.family], r.sku),
    )


# ----------------------------------------------------------------------
# Hashing + container sanity helpers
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


def _sha256_and_read_via_one_fd(
    path: Path, chunk: int = 4 * 1024 * 1024,
) -> tuple[str, bytearray]:
    """SHA256 ``path`` and return its full contents through ONE fd.

    Security-F3 (TOCTOU): the donor must NOT be re-opened by path
    between the SHA verification and the byte copy — on a hostile shared
    filesystem the file could be swapped in that window, so the manifest
    would record a verified hash while ``output_path`` received unpinned
    bytes. Opening once, hashing from that descriptor, then ``seek(0)``
    and reading the rest of the bytes through the *same* descriptor
    closes the swap window: both the hash and the copied bytes come from
    a single inode the OS holds open for the duration.

    Returns ``(hexdigest, contents)``. The whole donor (~50 MiB) is held
    in memory because the xil-class splice already materialises the full
    image as a ``bytearray`` to patch it in place.
    """
    h = hashlib.sha256()
    buf = bytearray()
    with open(path, "rb") as fh:
        while True:
            blk = fh.read(chunk)
            if not blk:
                break
            h.update(blk)
            buf.extend(blk)
    return h.hexdigest(), buf


def _analysis_sidecar_path(output_path: Path) -> Path:
    return Path(f"{output_path}.analysis.json")


def _unsafe_analysis_output_reason(
    output_path: Path, *, donor: Path, payload: Path
) -> str:
    """Return a refusal reason for any overwrite/alias-prone output."""

    sidecar = _analysis_sidecar_path(output_path)
    if output_path.is_symlink() or sidecar.is_symlink():
        return "analysis output and sidecar must not be symlinks"
    if output_path.exists() or sidecar.exists():
        return "analysis output and sidecar must both be new paths"
    try:
        resolved = output_path.resolve(strict=False)
        if resolved in {donor.resolve(strict=True), payload.resolve(strict=True)}:
            return "analysis output aliases a protected donor or payload input"
    except OSError as exc:
        return f"cannot resolve analysis output safely: {exc}"
    return ""


def _write_quarantined_analysis_artifact(
    *,
    output_path: Path,
    image_bytes: bytearray,
    sku: str,
    donor_sha256: str,
    payload_sha256: str,
) -> None:
    """Exclusively create an analysis image plus a fail-closed policy sidecar."""

    image_sha256 = hashlib.sha256(image_bytes).hexdigest()
    sidecar = _analysis_sidecar_path(output_path)
    document = {
        "schema": "dcent.vnish_xil_analysis.v1",
        "sku": sku,
        "image_path": output_path.name,
        "image_sha256": image_sha256,
        "donor_sha256": donor_sha256,
        "payload_sha256": payload_sha256,
        "proof_scope": "local_artifact_only",
        "write_authorized": False,
        "boot_proven": False,
        "persistent_install_authorized": False,
        "blockers": [
            "XIL update.image.gz XOR/container semantics are unresolved",
            "the paired detached signature would be stale after substitution",
        ],
    }
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    sidecar_created = False
    output_created = False
    try:
        with sidecar.open("x", encoding="utf-8", newline="\n") as handle:
            sidecar_created = True
            json.dump(document, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        with output_path.open("xb") as handle:
            output_created = True
            handle.write(image_bytes)
            handle.flush()
            os.fsync(handle.fileno())
    except (OSError, ValueError):
        if output_created:
            output_path.unlink(missing_ok=True)
        if sidecar_created:
            sidecar.unlink(missing_ok=True)
        raise


def _batch_root(repo_root: Path) -> Path:
    return repo_root / VNISH_BATCH_REL_ROOT


def repo_root_from_here() -> Path:
    """Walk up from this file to the repo root (the dir holding ``projects/``)."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "projects").is_dir() and (parent / "knowledge-base").is_dir():
            return parent
    # Fallback: src/dcent_toolbox/core/this -> repo root is parents[5]
    return here.parents[5]


def is_uboot_payload_container(data: bytes) -> bool:
    """True if ``data`` starts with a U-Boot legacy / VNish payload magic.

    Accepts both the real ``IH_MAGIC`` (``0x27051956``) and VNish's
    one-nibble-off ``update.image.gz`` marker (``0x27053956``, H9). Used
    only to *sanity-check* a candidate DCENT_OS payload before splicing
    it into the donor FAT — never to decrypt.
    """
    if len(data) < 4:
        return False
    magic = struct.unpack(">I", data[:4])[0]
    return magic in (UBOOT_LEGACY_MAGIC, VNISH_UPDATE_IMAGE_MAGIC)


def validate_detached_sig_len(sig_bytes: bytes) -> bool:
    """True if ``sig_bytes`` is a VNish RSA-2048 detached signature (256 B).

    Reuses the BMU verifier's canonical ``VNISH_SIG_FILE_LEN`` so this
    module and ``dcent verify-bmu`` never disagree (audit H10).
    """
    return len(sig_bytes) == VNISH_DETACHED_SIG_LEN


# ----------------------------------------------------------------------
# FAT16 payload splice (xil-class)
# ----------------------------------------------------------------------


def _decode_lfn_entry(entry: bytes) -> str:
    """Decode the UTF-16LE name fragment carried by one LFN dir entry.

    A FAT long-file-name entry packs 13 UTF-16LE code units across three
    fields: 5 at offset 1, 6 at offset 14, 2 at offset 28. The name is
    NUL-terminated and 0xFFFF-padded; we strip both.
    """
    raw = entry[1:11] + entry[14:26] + entry[28:32]
    units: list[bytes] = []
    for i in range(0, len(raw), 2):
        cu = raw[i:i + 2]
        if cu == b"\x00\x00" or cu == b"\xff\xff":
            break
        units.append(cu)
    return b"".join(units).decode("utf-16-le", "replace")


@dataclass(frozen=True)
class _Fat16Layout:
    fat_offsets: tuple[int, ...]
    root_offset: int
    root_entries: int
    data_offset: int
    cluster_bytes: int
    cluster_count: int


def _fat16_layout(img: bytearray, part_offset: int) -> Optional[_Fat16Layout]:
    """Admit bounded FAT16 geometry before following any on-disk offsets."""
    if part_offset < 0:
        return None
    vbr = img[part_offset:part_offset + 512]
    if len(vbr) != 512 or vbr[510:512] != b"\x55\xaa":
        return None
    bps = struct.unpack_from("<H", vbr, 11)[0]
    spc = vbr[13]
    reserved = struct.unpack_from("<H", vbr, 14)[0]
    fats = vbr[16]
    entries = struct.unpack_from("<H", vbr, 17)[0]
    fat_sectors = struct.unpack_from("<H", vbr, 22)[0]
    sectors = (struct.unpack_from("<H", vbr, 19)[0]
               or struct.unpack_from("<I", vbr, 32)[0])
    if (bps not in (512, 1024, 2048, 4096)
            or not spc or spc > 128 or spc & (spc - 1)
            or not reserved or fats not in (1, 2)
            or not entries or not fat_sectors):
        return None
    root_sector = reserved + fats * fat_sectors
    data_sector = root_sector + (entries * 32 + bps - 1) // bps
    clusters = (sectors - data_sector) // spc
    if (not 4085 <= clusters < 65525
            or (clusters + 2) * 2 > fat_sectors * bps
            or part_offset + sectors * bps > len(img)):
        return None
    offsets = tuple(part_offset + (reserved + i * fat_sectors) * bps
                    for i in range(fats))
    first_fat = img[offsets[0]:offsets[0] + fat_sectors * bps]
    if any(img[off:off + fat_sectors * bps] != first_fat for off in offsets[1:]):
        return None
    return _Fat16Layout(offsets, part_offset + root_sector * bps, entries,
                        part_offset + data_sector * bps, spc * bps, clusters)


def _find_fat16_file_region(
    img: bytearray, part_offset: int, filename: str,
) -> Optional[tuple[int, int, int]]:
    """Locate a root-directory file in the VNish FAT16 P1.

    Returns ``(data_offset, dir_entry_offset, current_size)`` or None.

    This is a *minimal* FAT16 root-directory walker scoped to the shape
    VNish's ``mkfs.fat`` produces. ``mkfs.fat`` writes an LFN-bearing
    name like ``update.image.gz`` as a run of contiguous long-file-name
    entries (attr ``0x0F``) followed by the short 8.3 alias entry
    (typically a generated ``UPDATE~1GZ``-class name). The walker
    therefore matches in two ways, in priority order:

    1. **LFN match** — accumulate contiguous LFN entries, decode the
       reconstructed long name (UTF-16LE), case-insensitively compare it
       to ``filename``. The cluster/size come from the *next* short
       entry. This is the path real donors hit.
    2. **Strict 8.3 fallback** — if no LFN run matched, fall back to the
       legacy strict 8.3 field comparison (covers hand-synthesised
       fixtures and any non-LFN donor).

    It is deliberately conservative: any structural surprise returns
    None so the caller fails closed rather than corrupting the donor.
    """
    layout = _fat16_layout(img, part_offset)
    if layout is None:
        return None

    name83 = _to_8_3(filename)
    want_lfn = (filename or "").strip().lower()
    # Accumulate the LFN fragments preceding the current short entry.
    # mkfs.fat writes them in reverse sequence order (highest seq first),
    # so we prepend each fragment.
    lfn_buffer = ""
    for i in range(layout.root_entries):
        ent_off = layout.root_offset + i * 32
        entry = img[ent_off:ent_off + 32]
        if len(entry) < 32:
            break
        first = entry[0]
        if first == 0x00:
            break  # end of directory
        if first == 0xE5:
            lfn_buffer = ""  # deleted — drop any partial LFN run
            continue
        attr = entry[11]
        if attr & 0x0F == 0x0F:
            # LFN component — accumulate (entries precede their short
            # entry, highest sequence first => prepend).
            lfn_buffer = _decode_lfn_entry(bytes(entry)) + lfn_buffer
            continue
        if attr & 0x18:
            lfn_buffer = ""  # volume label or directory — not our file
            continue

        long_name = lfn_buffer
        lfn_buffer = ""  # consumed by this short entry

        # (1) LFN match takes priority — this is what real donors hit.
        # (2) Strict 8.3 fallback for synthesised / non-LFN donors.
        matched = (
            (long_name and long_name.strip().lower() == want_lfn)
            or entry[:11] == name83
        )
        if not matched:
            continue
        start_clus = struct.unpack_from("<H", entry, 26)[0]
        size = struct.unpack_from("<I", entry, 28)[0]
        if not 2 <= start_clus < min(layout.cluster_count + 2, 0xFFF0):
            return None
        data_off = layout.data_offset + (start_clus - 2) * layout.cluster_bytes
        return data_off, ent_off, size
    return None


def _splice_fat16_file(
    img: bytearray, part_offset: int, region: tuple[int, int, int], payload: bytes,
) -> bool:
    """Replace an allocated file through its complete FAT chain.

    Validate the whole chain before mutation. Shorter replacements release the
    unused clusters and update every FAT copy and the directory size together;
    unrelated clusters between fragmented extents are never overwritten.
    The containing artifact remains quarantined: this proves no boot authority.
    """
    layout = _fat16_layout(img, part_offset)
    _, directory, size = region
    if layout is None or not payload or len(payload) > size:
        return False
    if not (layout.root_offset <= directory
            < layout.root_offset + layout.root_entries * 32
            and (directory - layout.root_offset) % 32 == 0):
        return False
    cluster = struct.unpack_from("<H", img, directory + 26)[0]
    expected = (size + layout.cluster_bytes - 1) // layout.cluster_bytes
    if not 0 < expected <= layout.cluster_count:
        return False
    chain: list[int] = []
    seen: set[int] = set()
    while True:
        if (not 2 <= cluster < min(layout.cluster_count + 2, 0xFFF0)
                or cluster in seen or len(chain) >= expected):
            return False
        seen.add(cluster)
        chain.append(cluster)
        cluster = struct.unpack_from("<H", img, layout.fat_offsets[0] + cluster * 2)[0]
        if cluster >= 0xFFF8:
            break
    if len(chain) != expected:
        return False
    # Held donors have a flat root. Refuse nested directories rather than
    # pretending their unexamined entries cannot alias this allocation.
    for index in range(layout.root_entries):
        off = layout.root_offset + index * 32
        entry = img[off:off + 32]
        if entry[0] == 0:
            break
        if entry[0] == 0xE5 or entry[11] == 0x0F or entry[11] & 0x08:
            continue
        if entry[11] & 0x10:
            return False
        if off != directory and struct.unpack_from("<H", entry, 26)[0] in seen:
            return False
    # Also reject a different file's chain joining this file midway through.
    for cluster in range(2, min(layout.cluster_count + 2, 0xFFF0)):
        successor = struct.unpack_from("<H", img, layout.fat_offsets[0] + cluster * 2)[0]
        if cluster not in seen and successor in seen:
            return False
    keep = (len(payload) + layout.cluster_bytes - 1) // layout.cluster_bytes
    for i, cluster in enumerate(chain):
        off = layout.data_offset + (cluster - 2) * layout.cluster_bytes
        chunk = payload[i * layout.cluster_bytes:(i + 1) * layout.cluster_bytes]
        img[off:off + layout.cluster_bytes] = chunk.ljust(layout.cluster_bytes, b"\x00")
        successor = chain[i + 1] if i + 1 < keep else (0xFFFF if i < keep else 0)
        for fat in layout.fat_offsets:
            struct.pack_into("<H", img, fat + cluster * 2, successor)
    struct.pack_into("<I", img, directory + 28, len(payload))
    return True


def _to_8_3(filename: str) -> bytes:
    """Convert a filename -> the 11-byte FAT 8.3 directory field.

    This is the *fallback* matcher only. For an LFN-bearing name like
    ``update.image.gz`` the real on-disk 8.3 entry is a generated alias
    (``UPDATE~1GZ``-class) that this function does NOT reproduce — so the
    primary match path in ``_find_fat16_file_region`` is the LFN scan
    (it reconstructs the long name from the contiguous attr-``0x0F``
    entries and compares case-insensitively). This strict-8.3 form is
    only consulted when no LFN run matched, which covers hand-
    synthesised fixtures and any donor that genuinely has no LFN
    entries. ``base.split('.')[0]`` + final extension; uppercased,
    space-padded to 8+3.
    """
    stem, _, ext = filename.rpartition(".")
    if not stem:
        stem = filename
        ext = ""
    base = stem.split(".")[0].upper()[:8].ljust(8)
    ext = ext.upper()[:3].ljust(3)
    return (base + ext).encode("ascii", "replace")


# ----------------------------------------------------------------------
# Top-level build
# ----------------------------------------------------------------------


def build_from_vnish(
    sku: str,
    payload_path: Optional[Path],
    output_path: Optional[Path],
    *,
    repo_root: Optional[Path] = None,
    skip_payload_magic_check: bool = False,
) -> FromVnishPlan:
    """Construct (or plan) a DCENT_OS SD image from a VNish donor.

    Parameters
    ----------
    sku:
        VNish batch SKU (alias-aware), e.g. ``s19jpro-bb`` / ``s19j-xil``.
    payload_path:
        DCENT_OS payload to splice in place of VNish's
        ``update.image.gz`` (xil-class only). May be None for a plan.
    output_path:
        Where to write the resulting DCENT_OS SD ``.img`` (xil-class).
    repo_root:
        Repo root override (tests). Defaults to autodetect.
    skip_payload_magic_check:
        Bypass the U-Boot/VNish payload-container magic sanity check.
        Off by default — keep it on unless the operator knows the
        DCENT_OS payload is a raw blob the donor boot.bin chains
        differently.
    """
    repo_root = repo_root or repo_root_from_here()
    resolved = normalize_sku(sku)
    src = VNISH_SOURCE_INVENTORY.get(resolved)

    if src is None:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family="unknown",
            outcome=BuildOutcome.UNKNOWN_SKU.value,
            supported=False,
            message=(
                f"Unknown VNish SKU '{sku}'. Run "
                "`dcent sdcard install --from-vnish --list` for the "
                "supported inventory."
            ),
            detail="No inventory row; nothing built; no device contacted.",
        )

    # --- structural refusals (aml / cv1835 / legacy) ----------------
    if src.family is VnishFamily.AML:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.REFUSED_STRUCTURAL.value,
            supported=False,
            message=(
                f"Custom Amlogic SD payload preparation remains unqualified for '{resolved}'. "
                "The exact S19k AML v1.2.6 source ZIP contains a public loader pointer; "
                "its 818,688-byte object is available in the exact complete stock recovery ZIP. "
                "Resolving that object prepares host inputs, not a bootable custom card."
            ),
            alternate_route=(
                "For the exact named S19k source pair, use `dcent recovery amlogic-vendor "
                "--source <complete-stock.zip> --vendor-source <s19k-v1.2.6.zip>`. "
                "No sibling model/version is inferred from a shared loader."
            ),
            detail=(
                "No image built, no device contacted, no block device "
                "written. Custom kernel/rootfs, board/controller and ROM acceptance remain "
                "unproved; this legacy outcome label describes this builder's current scope."
            ),
        )

    if src.family is VnishFamily.CV1835:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.REFUSED_STRUCTURAL.value,
            supported=False,
            message=(
                f"REFUSED: Cvitek CV1835 has no SD-boot install path for "
                f"'{resolved}'. CV1835 is eMMC-first; the VNish CV1835 "
                "bundle is a runtime rootfs-overlay swap "
                "(`bootos.sh` extracts `overlay.tar.gz` over the running "
                "stock rootfs), NOT a self-contained SD-bootable "
                "installer. There is no `boot.bin` first-stage to reuse."
            ),
            alternate_route=(
                "No alternate CV1835 deployment route is admitted. Retain "
                "the bundle for offline inspection only."
            ),
            detail=(
                "No image built, no device contacted, no block device "
                "written. The vendor overlay behavior is evidence, not a "
                "DCENT_OS artifact or runtime authority."
            ),
        )

    if src.family is VnishFamily.LEGACY:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.REFUSED_STRUCTURAL.value,
            supported=False,
            message=(
                f"REFUSED: '{resolved}' uses a different VNish boot model "
                "(S9 v3.9 ships a Vivado-blessed Zynq BOOT.bin; S17 v2.0.4 "
                "is a sysupgrade payload with no SD `boot.bin`). The "
                "from-vnish reuse model targets the v1.2.6 raw-disk "
                "`boot.bin`-at-LBA-1 flow only."
            ),
            alternate_route=(
                "For S9 SD recovery use the am1-S9 SD-recovery rail "
                "(`projects/dcentos/scripts/build_sd_image.sh` + JP4 "
                "jumper). For S17 use the sysupgrade install route."
            ),
            detail="No image built, no device contacted.",
        )

    # --- bb-class: delegate to Phase 2G (do NOT duplicate logic) ----
    if src.family is VnishFamily.BB:
        if resolved != "s19jpro-bb":
            return FromVnishPlan(
                sku=sku,
                resolved_sku=resolved,
                family=src.family.value,
                outcome=BuildOutcome.REFUSED_STRUCTURAL.value,
                supported=False,
                message=(
                    "REFUSED: the machine-checked AM3-BB boot contract is exact "
                    "to S19j Pro BB. The non-Pro boot.bin/DTB/carrier identity "
                    "cannot inherit that authorization."
                ),
                source_rel_path=src.rel_path,
                source_sha256_expected=src.sha256,
                bootbin_sha256_expected=src.bootbin_sha256 or "",
                detail="No image built, no device contacted.",
            )
        script = repo_root / PHASE_2G_SCRIPT_REL
        # Exact held boot.bin path the Phase 2G script now consumes by default.
        default_bootbin = (
            repo_root
            / VNISH_BATCH_REL_ROOT
            / "s19jpro-bb-v1.2.6/_partitions/p1_fat/boot.bin"
        )
        delegate_cmd = ["bash", str(script), "--label", VNISH_P1_LABEL]
        if payload_path is not None:
            delegate_cmd += ["--payload-tar", str(payload_path)]
        if output_path is not None:
            # Phase 2G owns its own output naming; we surface the
            # operator's intent as a note, not an override flag the
            # script doesn't expose.
            pass
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.DELEGATED.value,
            supported=script.is_file() and default_bootbin.is_file(),
            message=(
                f"EXPERIMENTAL DELEGATE: bb-class '{resolved}' uses the byte-exact "
                "VNish `boot.bin + go 0x88000000` flow owned by the "
                "Phase 2G builder. This subcommand does NOT duplicate "
                "that logic. The exact pinned blob statically proves a runtime "
                "RSAVerify patch-to-success before boot dispatch; physical cold "
                "boot remains unwitnessed and lab-only."
            ),
            source_rel_path=src.rel_path,
            source_sha256_expected=src.sha256,
            bootbin_sha256_expected=src.bootbin_sha256 or "",
            delegate_command=delegate_cmd,
            detail=(
                f"Phase 2G script: {PHASE_2G_SCRIPT_REL}. Expected donor "
                f"boot.bin (pinned SHA256 {src.bootbin_sha256}) at "
                f"{default_bootbin if not default_bootbin.is_file() else default_bootbin} "
                f"(present={default_bootbin.is_file()}); behavior analyzer and "
                f"builder present={script.is_file()}. No device "
                "contacted by this subcommand; the Phase 2G script writes "
                "only a regular .img — physical SD write is a separate "
                "`dcent sdcard write` step."
            ),
        )

    # --- xil-class: build here --------------------------------------
    assert src.family is VnishFamily.XIL
    donor = _batch_root(repo_root) / src.rel_path

    if not donor.is_file():
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.SOURCE_MISSING.value,
            supported=True,
            message=(
                f"SOURCE MISSING: the VNish donor image for '{resolved}' "
                "is not staged locally. The VNish batch is a large binary "
                "corpus that is not committed to the repo. Stage it, then "
                "re-run."
            ),
            source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
            source_sha256_expected=src.sha256,
            bootbin_sha256_expected=src.bootbin_sha256 or "",
            detail=(
                f"Expected donor at {donor} with SHA256 {src.sha256} "
                f"(should be exactly {VNISH_SD_IMAGE_SIZE_BYTES} bytes). "
                "No image built, no device contacted."
            ),
        )

    # Security-F3 (TOCTOU): hash AND slurp the donor through a single
    # file descriptor. Every later use of the donor bytes (the splice)
    # reads from ``donor_bytes`` in memory — the path is never re-opened
    # between verify and copy, so a hostile-FS swap cannot land unpinned
    # bytes in the output while the manifest still records a good hash.
    actual, donor_bytes = _sha256_and_read_via_one_fd(donor)
    if actual != src.sha256:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.SOURCE_HASH_MISMATCH.value,
            supported=True,
            message=(
                f"FAIL-CLOSED: the VNish donor for '{resolved}' is present "
                "but its SHA256 does NOT match the canonical pin. Refusing "
                "to splice a DCENT_OS payload into an unverified donor "
                "boot chain."
            ),
            source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
            source_sha256_expected=src.sha256,
            source_sha256_actual=actual,
            detail=(
                f"expected={src.sha256} actual={actual}. No image built, "
                "no device contacted. Re-stage the canonical VNish "
                "v1.2.6 batch image."
            ),
        )

    # Donor verified. If no payload/output supplied, this is a plan: nothing is
    # built and no device is contacted. We reuse SOURCE_MISSING as the machine
    # outcome (no dedicated PLAN rung yet); the human-readable message below
    # carries the "PLAN: donor verified" truth, and source_sha256_actual is set.
    if payload_path is None or output_path is None:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.SOURCE_MISSING.value,
            supported=False,
            message=(
                f"PLAN: donor verified for '{resolved}'. Supply "
                "--payload <dcentos-payload> and --output <img> to create "
                "a quarantined local-analysis artifact. This does not produce "
                "authorized, bootable, or installable SD media."
            ),
            source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
            source_sha256_expected=src.sha256,
            source_sha256_actual=actual,
            bootbin_sha256_expected=src.bootbin_sha256 or "",
            detail=(
                "Donor SHA256 matches the canonical pin. Plan only — "
                "no image written, no device contacted."
            ),
        )

    payload_path = Path(payload_path)
    output_path = Path(output_path)
    if not payload_path.is_file():
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.PAYLOAD_INVALID.value,
            supported=True,
            message=f"PAYLOAD MISSING: {payload_path} is not a file.",
            source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
            source_sha256_expected=src.sha256,
            source_sha256_actual=actual,
            detail="No image built, no device contacted.",
        )

    unsafe_output = _unsafe_analysis_output_reason(
        output_path, donor=donor, payload=payload_path
    )
    if unsafe_output:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.FAILED.value,
            supported=False,
            message=f"ANALYSIS OUTPUT REFUSED: {unsafe_output}.",
            source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
            source_sha256_expected=src.sha256,
            source_sha256_actual=actual,
            detail="No output was created, removed, or overwritten; no device was contacted.",
        )

    try:
        if payload_path.stat().st_size > VNISH_SD_IMAGE_SIZE_BYTES:
            payload_bytes = b""
            payload_oversized = True
        else:
            with payload_path.open("rb") as handle:
                payload_bytes = handle.read(VNISH_SD_IMAGE_SIZE_BYTES + 1)
            payload_oversized = len(payload_bytes) > VNISH_SD_IMAGE_SIZE_BYTES
    except OSError as exc:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.PAYLOAD_INVALID.value,
            supported=False,
            message=f"PAYLOAD READ REFUSED: {exc}",
            source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
            source_sha256_expected=src.sha256,
            source_sha256_actual=actual,
            detail="No output was created and no device was contacted.",
        )
    if payload_oversized:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.PAYLOAD_INVALID.value,
            supported=False,
            message="PAYLOAD REFUSED: candidate exceeds the bounded donor image size.",
            source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
            source_sha256_expected=src.sha256,
            source_sha256_actual=actual,
            detail="No output was created and no device was contacted.",
        )
    if not payload_bytes:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.PAYLOAD_INVALID.value,
            supported=True,
            message=f"PAYLOAD EMPTY: {payload_path} is zero bytes.",
            source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
            source_sha256_expected=src.sha256,
            source_sha256_actual=actual,
            detail="No image built, no device contacted.",
        )

    if not skip_payload_magic_check and not is_uboot_payload_container(
        payload_bytes
    ):
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.PAYLOAD_INVALID.value,
            supported=True,
            message=(
                "PAYLOAD MAGIC: the DCENT_OS payload does not start with a "
                "U-Boot legacy / VNish payload-container magic "
                "(0x27051956 or 0x27053956). The VNish Zynq boot.bin "
                "chains a U-Boot legacy `update.image.gz`. If the "
                "DCENT_OS payload is a raw blob the boot.bin handles "
                "differently, re-run with --skip-payload-magic-check."
            ),
            source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
            source_sha256_expected=src.sha256,
            source_sha256_actual=actual,
            detail="No image built, no device contacted.",
        )

    # Splice: work entirely on the already-verified in-memory donor
    # bytes (Security-F3 — no path re-open). Output and quarantine sidecar are
    # exclusive-create only; validation failures never remove an existing path.
    try:
        img = bytearray(donor_bytes)
        part_offset = VNISH_P1_LBA * 512
        region = _find_fat16_file_region(
            img, part_offset, VNISH_PAYLOAD_FILENAME
        )
        spliced = region is not None and _splice_fat16_file(
            img, part_offset, region, payload_bytes,
        )
        if not spliced:
            return FromVnishPlan(
                sku=sku,
                resolved_sku=resolved,
                family=src.family.value,
                outcome=BuildOutcome.PAYLOAD_INVALID.value,
                supported=True,
                message=(
                    "SPLICE REFUSED: could not safely place the DCENT_OS "
                    "payload into the donor FAT16 cluster region for "
                    f"`{VNISH_PAYLOAD_FILENAME}` "
                    + (
                        "(payload exceeds the slot or the FAT allocation "
                        "chain is inconsistent — use a valid donor and a "
                        "payload that fits its existing file)"
                        if region is not None
                        else "(could not locate the file in the donor "
                        "root directory — donor layout unexpected)"
                    )
                    + ". Failing closed; no output was created."
                ),
                source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
                source_sha256_expected=src.sha256,
                source_sha256_actual=actual,
                detail="No usable image produced; no device contacted.",
            )
        # Splice succeeded — only now create the quarantined artifact pair.
        _write_quarantined_analysis_artifact(
            output_path=output_path,
            image_bytes=img,
            sku=resolved,
            donor_sha256=actual,
            payload_sha256=hashlib.sha256(payload_bytes).hexdigest(),
        )
    except OSError as exc:
        return FromVnishPlan(
            sku=sku,
            resolved_sku=resolved,
            family=src.family.value,
            outcome=BuildOutcome.FAILED.value,
            supported=False,
            message=f"BUILD FAILED: {exc}",
            source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
            source_sha256_expected=src.sha256,
            source_sha256_actual=actual,
            detail="No usable image produced; no device contacted.",
        )

    return FromVnishPlan(
        sku=sku,
        resolved_sku=resolved,
        family=src.family.value,
        outcome=BuildOutcome.BUILT.value,
        supported=False,
        message=(
            f"ANALYSIS ARTIFACT BUILT for '{resolved}' from a verified donor. "
            "The update.image.gz substitution is quarantined by a mandatory "
            ".analysis.json sidecar and is not authorized for physical media."
        ),
        source_rel_path=str(Path(VNISH_BATCH_REL_ROOT) / src.rel_path),
        source_sha256_expected=src.sha256,
        source_sha256_actual=actual,
        bootbin_sha256_expected=src.bootbin_sha256 or "",
        output_image_path=str(output_path),
        detail=(
            f"Donor verified (SHA256 {actual}). DCENT_OS payload "
            f"{len(payload_bytes):,} B spliced into the FAT16 "
            f"`{VNISH_PAYLOAD_FILENAME}` region. XOR/container/signature and "
            "boot semantics remain unresolved; no device was contacted."
        ),
    )


__all__ = [
    "VnishFamily",
    "BuildOutcome",
    "VnishSourceImage",
    "FromVnishPlan",
    "VNISH_SOURCE_INVENTORY",
    "VNISH_SD_IMAGE_SIZE_BYTES",
    "VNISH_P1_LABEL",
    "VNISH_PAYLOAD_FILENAME",
    "VNISH_DETACHED_SIG_LEN",
    "UBOOT_LEGACY_MAGIC",
    "VNISH_UPDATE_IMAGE_MAGIC",
    "PHASE_2G_SCRIPT_REL",
    "normalize_sku",
    "resolve_source",
    "list_skus",
    "is_uboot_payload_container",
    "validate_detached_sig_len",
    "build_from_vnish",
    "repo_root_from_here",
]
