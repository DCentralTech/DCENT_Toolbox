# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CV1835 (Bitmain CVCtrl) eMMC recovery/install transaction — I04 lane.

This module converts the held stock/Phoenix/FIP/update evidence into (1) an
exact, byte-precise DCENT artifact contract for the CV1835 eMMC layout and
(2) the ACTUAL install/recovery transaction that applies such an artifact as
one resumable, backup-first, independently-read-back storage transaction.

Held-byte provenance (verified in-memory by
:mod:`dcent_toolbox.core.cv1835_bcb100_variant_evidence`; see
internal development notes
for the full citation map):

* **Stock BMU update semantics** — held
  research/extractions/bitmain-stock-s19jpro-20221226/unpacked/inner/
  CVCtrl_extracted/usr/sbin/updateporc.sh`` (SHA-256
  ``7d71a77812fec585674b874078a0d79a7c34948c3bdabc27e6f75f93b6e895c1``):
  FileParser signature checks split the signed BMU into ``uImage`` ->
  ``boot.emmc`` -> ``/dev/mmcblk0p1``, ``BOOT.bin`` -> ``minerfs.gz`` ->
  ``/dev/mmcblk0p3``, ``devicetree.dtb`` -> ``sig.bin`` ->
  ``/dev/mmcblk0p4``; each payload is ``openssl dgst -sha256 -verify``-ed
  against the intermediate ``miner.pem``; each target partition is written
  as ``blkdiscard /dev/mmcblk0pN`` followed by ``dd if=<payload>``, then
  ``sleep 3`` and ``sync``.  The stock script performs NO backup and NO
  readback — the transaction below supplies both.
* **GPT/eMMC topology** — the five held sd2nand recovery bundles all declare
  the same 3,700,000 KiB eMMC with 512-byte sectors and seven GPT
  partitions: kernel @LBA 8192 (32768 LBAs), marker @40960 (2048), minerfs
  @43008 (65536), sig @108544 (4096), config @112640 (17824), miner @130464
  (17824), nvdata @148288 (2097152).  CIMG v1 destination LBAs agree:
  boot.emmc->8192, minerfs.gz->43008, sig.bin->108544, gpt.img->0.
* **Boot chain stays forbidden** — ``gpt.img`` (destination LBA 0),
  ``fip.bin`` (no self-described destination; eMMC boot partitions are
  outside the user area) and ``ramboot.itb`` (bootstrap only; no held
  cvi_burn/USB entry contract) are structurally unwritable by this
  transaction.  A DCENT artifact that demands their application refuses.
* **Phoenix / nvdata** — held Phoenix Scanner evidence proves only an
  external SSH janitor that re-invokes ``/nvdata/anthillos/scripts/boot``
  after a power cycle; ``nvdata`` (p7) is therefore a PRESERVED window here,
  never an install target.

LOAD-BEARING RULES (do not regress):

* **Authority-gated (EvidenceOnly posture).**  The enablement-matrix row for
  every ``cv1835-*`` target is ``install_authorization: "denied"`` at HEAD
  and no CV runtime/storage admission exists (R16 keeps the constructor
  fail-closed).  :func:`mint_cv_install_authority` therefore refuses to mint
  an authority from the CURRENT matrix, and every transaction entry refuses
  before ANY contact without a minted authority.  Authority is minted ONLY
  through the canonical reader (``load_enablement_matrix``/``policy_for``;
  vocabulary ``denied|lab_only|public_beta|production``) with the derived
  typed facets, and the bound row snapshot is digest-validated at every
  transaction entry — the stale ``"authorized"`` literal of the round-4
  REVIEW_BOOTSTRAP defect is gone and unsatisfiable-by-construction minting
  with it.  This module can be
  desk-complete and still refuse at runtime authority — promoting the matrix
  row is a deliberate, evidence-backed operator decision, never an edit made
  inside this lane.
* **Boot chain and GPT are never written.**  No code path here can write
  LBA 0..8191 (the pre-kernel GPT region), any non-writable GPT window, or
  the eMMC boot partitions (FIP territory).  The adapter seam refuses them
  and the executor never asks.
* **Backup before the first mutation.**  Every one of the seven windows is
  captured (sparse) and staged into the workspace BEFORE the first
  ``write_window``; preserved windows are re-verified byte-exact before and
  after the drive.
* **blkdiscard-then-dd semantics with observed erased fill.**  A window
  write is ``discard(whole window) -> write payload prefix``, mirroring the
  stock script exactly.  Because a discarded eMMC sector's read-back fill
  is device-defined, the executor records the fill byte OBSERVED from the
  adapter's discard receipt and verifies the tail against THAT value — it
  never assumes ``0xFF``.
* **Independent readback per window.**  After each write the full window is
  read back (payload prefix byte-equal + tail equal to the observed erased
  fill); any mismatch stops the attempt and drives the restore path, never
  a continuation toward completion.
* **Fail-closed identity.**  Wrong fw-info model/platform, wrong subtype,
  wrong board target, wrong eMMC size, one-LBA GPT drift, and a foreign
  (different-unit) artifact all refuse BEFORE the first mutation.
* **No reboot is performed.**  Success state is ``dcent_installed_boot_pending``;
  only an operator power cycle plus a fresh fingerprint observation via
  :func:`confirm_dcent_boot` reaches ``install_committed_observed``.  A
  reboot alone is never accepted-share or mining proof.
* **Single-slot platform.**  CV1835 has no A/B fallback
  : the transaction's rollback is the
  verified factory backup restored into the same windows, not a slot flip.

Schema: ``dcent-toolbox.cv1835-emmc-transaction/v1``.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field, fields
from pathlib import Path
import stat
import struct
from typing import Mapping, Protocol, Sequence, runtime_checkable
import uuid
import zlib

from dcent_toolbox.core.cv1835_service_lifecycle import EXACT_M1_SELECTORS
from dcent_toolbox.core.cv1835_service_products import PRODUCT_ORIGINS
from dcent_toolbox.core.dcentos_install_matrix import (
    EnablementMatrixError,
    HardwareEnablementRow,
    load_enablement_matrix,
    policy_for,
)

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

TRANSACTION_SCHEMA = "dcent-toolbox.cv1835-emmc-transaction/v1"
ARTIFACT_SCHEMA = "dcent-toolbox.cv1835-install-artifact/v1"
AUTHORITY_SCHEMA = "dcent-toolbox.cv-install-authority/v1"

SECTOR = 512  # GPT logical block size of the held topology
_CIMG_HEADER_BYTES = 128
EMMC_SIZE_KIB = 3_700_000  # held partition_emmc_miner.xml size_in_kb
EMMC_SIZE_BYTES = EMMC_SIZE_KIB * 1024
EMMC_TOTAL_LBAS = EMMC_SIZE_BYTES // SECTOR  # 7,400,000

STOCK_UPDATE_SCRIPT_SHA256 = (
    "7d71a77812fec585674b874078a0d79a7c34948c3bdabc27e6f75f93b6e895c1"
)
STOCK_UPDATE_SCRIPT_RELATIVE_PATH = (
    "research/extractions/bitmain-stock-s19jpro-20221226/unpacked/inner/"
    "CVCtrl_extracted/usr/sbin/updateporc.sh"
)

# Proof-ladder states.
PROOF_PREPARED = "cv_install_prepared"
PROOF_WRITE_VERIFIED = "cv_windows_write_verified"
PROOF_BOOT_PENDING = "dcent_installed_boot_pending"
PROOF_COMMIT_OBSERVED = "install_committed_observed"
PROOF_RESTORED_AFTER_FAULT = "restored_factory_state_after_fault"
PROOF_RECOVERY_REQUIRED = "recovery_required"
PROOF_REFUSED_BEFORE_WRITE = "refused_before_write"

MAX_EVENTS = 128
ERASED_FILL_TOKENS = ("0x00", "0xff")


class CvEmmcTransactionError(ValueError):
    """Any fail-closed refusal or transaction-contract violation."""


class PowerLossInterrupt(BaseException):
    """Re-raised transport power-loss signal.

    Modeled as BaseException (I05 doctrine) so a power cut cannot run an
    in-process rollback handler; recovery happens on a fresh
    :func:`resume_install_transaction` entry against the durable journal.
    """


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(data: object) -> bytes:
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


# --------------------------------------------------------------------------
# LBA-granular sparse image (erased sectors implicit)
# --------------------------------------------------------------------------

_SPARSE_V1 = "lba-sparse-image/v1"
_SPARSE_V2 = "lba-sparse-image/v2"
_SPARSE_RECORD = struct.Struct(f"<I{SECTOR}s")
_MAX_WINDOW_LBAS = (1 << 30) // SECTOR  # nvdata is the largest captive window.
_MAX_LEGACY_INDEX = _MAX_WINDOW_LBAS * (len(str(_MAX_WINDOW_LBAS)) + 1) + 4096


@dataclass
class LbaSparseImage:
    """A window-sized image stored as explicit 512-byte sectors.

    Missing sectors are the erased fill.  Sector-block equality with erased
    elision is exact byte-equality given the media invariant that a discarded
    (unwritten) sector reads back as one constant fill byte recorded by the
    adapter at discard time.
    """

    size_lbas: int
    sector: int
    sectors: dict[int, bytes]
    fill: str = "0xff"  # fill assumed for implicit sectors

    def __post_init__(self) -> None:
        if self.sector != SECTOR:
            raise CvEmmcTransactionError("sector size must be the pinned 512")
        if self.size_lbas <= 0:
            raise CvEmmcTransactionError("sparse image must span positive LBAs")
        if self.fill not in ERASED_FILL_TOKENS:
            raise CvEmmcTransactionError("erased fill token must be 0x00 or 0xff")
        fill = bytes([int(self.fill, 16)]) * SECTOR
        for index, data in self.sectors.items():
            if not isinstance(data, bytes) or len(data) != SECTOR:
                raise CvEmmcTransactionError("sparse sector length differs")
            if data == fill:
                raise CvEmmcTransactionError(
                    "fill sectors must stay implicit (erased)"
                )
            if not 0 <= index < self.size_lbas:
                raise CvEmmcTransactionError("sparse sector index out of window")

    @classmethod
    def from_bytes(cls, data: bytes, *, fill: str = "0xff") -> "LbaSparseImage":
        if len(data) % SECTOR:
            raise CvEmmcTransactionError("image is not 512-byte sector aligned")
        fill_byte = bytes([int(fill, 16)]) * SECTOR
        sectors: dict[int, bytes] = {}
        for index in range(len(data) // SECTOR):
            sector = data[index * SECTOR:(index + 1) * SECTOR]
            if sector != fill_byte:
                sectors[index] = sector
        return cls(size_lbas=len(data) // SECTOR, sector=SECTOR,
                   sectors=sectors, fill=fill)

    def read(self) -> bytes:
        fill = bytes([int(self.fill, 16)]) * SECTOR
        return b"".join(
            self.sectors.get(index, fill) for index in range(self.size_lbas)
        )

    def logical_sha256(self) -> str:
        """Hash every logical byte, batching sparse constant-fill runs only."""
        digest = hashlib.sha256()
        fill = bytes([int(self.fill, 16)]) * SECTOR
        # Preserve legacy lookup behavior for dense images and unusual keys
        # accepted by the old constructor. No digest is cached or elided.
        if (type(self.sectors) is not dict
                or type(self.size_lbas) is not int or self.size_lbas <= 0
                or len(self.sectors) > self.size_lbas // 8
                or any(type(index) is not int for index in self.sectors)):
            for index in range(self.size_lbas):
                digest.update(self.sectors.get(index, fill))
            return digest.hexdigest()
        block_lbas = 2048  # one MiB; geometry and sector size are unchanged
        fill_block = fill * block_lbas
        indices = sorted(index for index in self.sectors if 0 <= index < self.size_lbas)
        position = 0
        for index in indices + [self.size_lbas]:
            remaining = index - position
            while remaining > 0:
                count = min(remaining, block_lbas)
                digest.update(fill_block[:count * SECTOR])
                remaining -= count
            if index < self.size_lbas:
                digest.update(self.sectors[index])
                position = index + 1
        return digest.hexdigest()

    def equals(self, other: "LbaSparseImage") -> bool:
        return (self.size_lbas == other.size_lbas and self.sector == other.sector
                and self.fill == other.fill and self.sectors == other.sectors)

    def store(self, directory: Path) -> str:
        """Publish the packed records, then commit them with the index."""
        if self.size_lbas > _MAX_WINDOW_LBAS:
            raise CvEmmcTransactionError("sparse image exceeds the largest Cvitek window")
        directory.mkdir(mode=0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        descriptor = os.open(directory / "sectors.bin", flags, 0o600)
        with os.fdopen(descriptor, "wb", buffering=1 << 20) as stream:
            for index in sorted(self.sectors):
                stream.write(_SPARSE_RECORD.pack(index, self.sectors[index]))
            stream.flush()
            os.fsync(stream.fileno())
        digest = self.logical_sha256()
        _create(directory / "index.json", _json({
            "schema": _SPARSE_V2, "size_lbas": self.size_lbas, "sector": self.sector,
            "fill": self.fill, "sha256": digest, "record_count": len(self.sectors),
        }))
        _sync_directory(directory.parent)
        return digest

    @classmethod
    def load(cls, directory: Path, *, expected_sha256: str | None = None,
             max_lbas: int = _MAX_WINDOW_LBAS) -> "LbaSparseImage":
        index, sectors = _read_sparse_image(directory, materialize=True, max_lbas=max_lbas)
        if expected_sha256 is not None and index["sha256"] != expected_sha256:
            raise CvEmmcTransactionError(f"retained sparse image differs from prepared digest: {directory.name}")
        return cls(index["size_lbas"], SECTOR, sectors, index["fill"])

    @staticmethod
    def verified_digest(directory: Path) -> str:
        """Check the complete logical image without retaining its sectors."""
        index, _ = _read_sparse_image(directory, materialize=False)
        return index["sha256"]


def _sparse_records(directory: Path, index: dict):
    if index["schema"] == _SPARSE_V1:
        for number in index["sectors"]:
            if not isinstance(number, int) or not 0 <= number < index["size_lbas"]:
                raise CvEmmcTransactionError("sparse image sector index out of window")
            yield number, _read_file(directory / f"s{number:09d}.bin", SECTOR)
        return

    path = directory / "sectors.bin"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    if path.is_symlink():
        raise CvEmmcTransactionError("regular file required: sectors.bin")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        remaining = index["record_count"] * _SPARSE_RECORD.size
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != remaining:
            raise CvEmmcTransactionError("sparse image packed file size differs")
        while remaining:
            size = min(remaining, _SPARSE_RECORD.size * 2048)
            block = stream.read(size)
            if len(block) != size:
                raise CvEmmcTransactionError("sparse image packed file ended early")
            yield from _SPARSE_RECORD.iter_unpack(block)
            remaining -= size
        if stream.read(1):
            raise CvEmmcTransactionError("sparse image packed file grew during verification")


def _read_sparse_image(directory: Path, *, materialize: bool,
                       max_lbas: int = _MAX_WINDOW_LBAS) -> tuple[dict, dict[int, bytes]]:
    index = json.loads(_read_file(directory / "index.json", _MAX_LEGACY_INDEX))
    if type(index) is not dict or index.get("schema") not in (_SPARSE_V1, _SPARSE_V2):
        raise CvEmmcTransactionError("sparse image index schema differs")
    size_lbas = index.get("size_lbas")
    if (type(size_lbas) is not int or not 0 < size_lbas <= min(max_lbas, _MAX_WINDOW_LBAS)
            or index.get("sector") != SECTOR or index.get("fill") not in ERASED_FILL_TOKENS):
        raise CvEmmcTransactionError("sparse image index geometry differs")
    if index["schema"] == _SPARSE_V1:
        if not isinstance(index.get("sectors"), list) or len(index["sectors"]) > size_lbas:
            raise CvEmmcTransactionError("sparse image sector list differs")
    elif type(index.get("record_count")) is not int or not 0 <= index["record_count"] <= size_lbas:
        raise CvEmmcTransactionError("sparse image record count differs")

    fill = bytes([int(index["fill"], 16)]) * SECTOR
    fill_block = fill * 2048
    digest = hashlib.sha256()
    position = 0
    sectors: dict[int, bytes] = {}
    for number, data in _sparse_records(directory, index):
        if not position <= number < size_lbas or len(data) != SECTOR or data == fill:
            raise CvEmmcTransactionError("sparse image record order or data differs")
        _update_fill(digest, fill_block, (number - position) * SECTOR)
        digest.update(data)
        if materialize:
            sectors[number] = data
        position = number + 1
    _update_fill(digest, fill_block, (size_lbas - position) * SECTOR)
    if digest.hexdigest() != index.get("sha256"):
        raise CvEmmcTransactionError("retained sparse image digest differs")
    return index, sectors


def _update_fill(digest, fill_block: bytes, byte_count: int) -> None:
    while byte_count >= len(fill_block):
        digest.update(fill_block)
        byte_count -= len(fill_block)
    if byte_count:
        digest.update(fill_block[:byte_count])


# --------------------------------------------------------------------------
# The pinned CV1835 eMMC window map (Deliverable 1 — artifact contract)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class CvEmmcWindow:
    """One GPT window of the held CV1835 eMMC topology, byte-precise."""

    part: str  # /dev/mmcblk0pN
    name: str
    start_lba: int
    size_lbas: int
    role: str  # writable | preserved | boot_chain_forbidden
    stock_source_member: str  # held recovery-bundle member / stock BMU file
    evidence: str

    @property
    def start_byte(self) -> int:
        return self.start_lba * SECTOR

    @property
    def size_bytes(self) -> int:
        return self.size_lbas * SECTOR

    @property
    def end_lba(self) -> int:  # exclusive
        return self.start_lba + self.size_lbas


_GPT_CITATION = (
    "held sd2nand recovery bundles (all five share this topology), parsed and "
    "hash-verified by dcent_toolbox.core.cv1835_bcb100_variant_evidence: "
    "gpt.img entry_lba=2, 128 entries x 128 bytes; partition table "
    "kernel/marker/minerfs/sig/config/miner/nvdata; physical "
    "partition_emmc_miner.xml size_in_kb=3700000 type=emmc"
)

CV1835_EMMC_WINDOWS: tuple = (
    CvEmmcWindow(
        "p1", "kernel", 8192, 32768, "writable", "boot.emmc",
        _GPT_CITATION + "; CIMG destination_lba=8192; stock BMU uImage->"
        "boot.emmc->/dev/mmcblk0p1",
    ),
    CvEmmcWindow(
        "p2", "marker", 40960, 2048, "preserved", "",
        _GPT_CITATION,
    ),
    CvEmmcWindow(
        "p3", "minerfs", 43008, 65536, "writable", "minerfs.gz",
        _GPT_CITATION + "; CIMG destination_lba=43008; stock BMU BOOT.bin->"
        "minerfs.gz->/dev/mmcblk0p3",
    ),
    CvEmmcWindow(
        "p4", "sig", 108544, 4096, "writable", "sig.bin",
        _GPT_CITATION + "; CIMG destination_lba=108544; stock BMU "
        "devicetree.dtb->sig.bin->/dev/mmcblk0p4 (Bitmain trust-root bundle; "
        "overwriting it replaces the stock verification anchors, so the "
        "transaction records it in the journal explicitly)",
    ),
    CvEmmcWindow(
        "p5", "config", 112640, 17824, "preserved", "config.emmc",
        _GPT_CITATION + "; ext4 mountpoint /config (factory_kernel.bin "
        "bootcount>3 recovery territory per feedback_cv1835_no_a_b_fallback)",
    ),
    CvEmmcWindow(
        "p6", "miner", 130464, 17824, "preserved", "miner.emmc",
        _GPT_CITATION + "; ext4 mountpoint /miner",
    ),
    CvEmmcWindow(
        "p7", "nvdata", 148288, 2097152, "preserved", "nvdata.emmc",
        _GPT_CITATION + "; ext4 mountpoint /nvdata; held Phoenix evidence "
        "scopes /nvdata/anthillos persistence — never an install target",
    ),
)

WRITABLE_WINDOWS = tuple(w for w in CV1835_EMMC_WINDOWS if w.role == "writable")
PRESERVED_WINDOWS = tuple(w for w in CV1835_EMMC_WINDOWS if w.role == "preserved")

# Pre-kernel region: protective MBR + primary GPT + entry area + unallocated
# LBAs before the first partition.  gpt.img's destination (LBA 0) lives here.
GPT_REGION_END_LBA = 8192  # first byte of kernel

M1_SELECTOR_BOARD_TARGETS = frozenset(PRODUCT_ORIGINS)

# Layer B reversible overlay lane: writes ONLY p3 (minerfs @ LBA 43008, 32 MiB)
# after full 7-window backup. Boot chain (fip.bin, gpt.img, RSA-locked p1
# boot.emmc FIT, p4 sig.bin, ramboot.itb) and preserved partitions (p2/p5/p6/p7)
# are structurally unwritable on the reversible p3 overlay lane.
REVERSIBLE_P3_OVERLAY_WRITABLE_WINDOWS = frozenset({"minerfs"})
REVERSIBLE_P3_OVERLAY_FORBIDDEN_WINDOWS = frozenset(
    {"kernel", "marker", "sig", "config", "miner", "nvdata"}
)
REVERSIBLE_P3_OVERLAY_FORBIDDEN_ARTIFACTS = frozenset(
    {"fip.bin", "gpt.img", "boot.emmc", "ramboot.itb", "mmcblk0p1", "mmcblk0boot0", "mmcblk0boot1"}
)

BOARD_TARGETS = frozenset({
    "cv1835-s19jpro", "cv1835-s19kpro", "cv1835-s19xp", "cv1835-s19jxp",
    "cv1835-s19pro", "cv1835-s19i",
    "cv1835-t19", "cv1835-t21", "cv1835-s21", "cv1835-s21plus-hydro",
}) | M1_SELECTOR_BOARD_TARGETS

# Held recovery-bundle evidence ids whose model_key maps to board targets.
HELD_BUNDLE_MODEL_KEYS = {
    "s19kpro": "cv1835-s19kpro",
    "s19xp": "cv1835-s19xp",
    "s19j-xp": "cv1835-s19jpro",  # family-scoped S19j XP bundle evidence
    "s19pro": "cv1835-s19jpro",   # family-scoped S19 Pro bundle evidence
    "t21": "cv1835-t21",
}


def window_by_name(name: str) -> CvEmmcWindow:
    for window in CV1835_EMMC_WINDOWS:
        if window.name == name:
            return window
    raise CvEmmcTransactionError(f"unknown CV1835 eMMC window {name!r}")


def _windows_agree_with_contract(observed: Sequence[Mapping]) -> bool:
    if len(observed) != len(CV1835_EMMC_WINDOWS):
        return False
    for expected, actual in zip(CV1835_EMMC_WINDOWS, observed):
        if (str(actual.get("name")) != expected.name
                or int(actual["start_lba"]) != expected.start_lba
                or int(actual["size_lbas"]) != expected.size_lbas):
            return False
    return True


@dataclass(frozen=True)
class Cv1835ArtifactContract:
    """The typed contract a DCENT CV1835 install/recovery artifact must satisfy.

    Byte-precise: payload slots bind to the pinned GPT windows above, CIMG
    v1 framing is verified when present, and the boot chain is structurally
    excluded.  This object is data + verification, never an execution grant.
    """

    schema: str = ARTIFACT_SCHEMA
    platform: str = "cv"
    soc: str = "cv1835"
    sector: int = SECTOR
    emmc_size_kib: int = EMMC_SIZE_KIB
    windows: tuple = CV1835_EMMC_WINDOWS
    writable_window_names: tuple = tuple(w.name for w in WRITABLE_WINDOWS)
    preserved_window_names: tuple = tuple(w.name for w in PRESERVED_WINDOWS)
    forbidden_regions: tuple = (
        "gpt-lba0-8191 (gpt.img destination LBA 0; no safe GPT transaction "
        "or rollback is held)",
        "fip.bin destination (eMMC boot partitions outside the user area; "
        "no self-described destination and no held rollback)",
        "ramboot.itb (bootstrap-only FIT; no held cvi_burn/USB entry contract)",
    )
    cimg_destination_lbas: dict = field(default_factory=lambda: (
        {"boot.emmc": 8192, "gpt.img": 0, "minerfs.gz": 43008, "sig.bin": 108544}
    ))
    stock_update_semantics: tuple = (
        "signed BMU split by FileParser -s <subtype> against "
        "/etc/bitmain.pub or /etc/bitmain-release.pub",
        "per-payload openssl dgst -sha256 -verify against the intermediate "
        "miner.pem (miner.pem.sig verified against the pinned public key)",
        "write order blkdiscard+dd: p1 boot.emmc, then p4 sig.bin, then p3 "
        "minerfs.gz; sleep 3; sync",
        "stock performs no backup and no readback — this transaction "
        "supplies both",
    )
    stock_update_script_sha256: str = STOCK_UPDATE_SCRIPT_SHA256
    requirements: tuple = (
        "operator-minted install authority (enablement matrix row promoted)",
        "identity gate: fw-info miner/model/platform=cv, /etc/subtype, "
        "board_target, and 3,700,000 KiB eMMC witness all exact",
        "GPT topology gate: observed partitions equal the pinned windows",
        "sparse backup of all seven windows before the first mutation",
        "per-window independent readback: payload prefix byte-equal plus "
        "tail equal to the discard-observed erased fill",
        "preserved windows re-verified byte-exact after the drive",
        "hash-chained journal; every interruption point recovers via resume",
        "factory restore drives the verified before-images back; a failed "
        "attempt never silently continues",
        "no reboot is performed by the transaction; boot proof is a "
        "separate observed-fingerprint gate",
    )

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "platform": self.platform,
            "soc": self.soc,
            "sector": self.sector,
            "emmc_size_kib": self.emmc_size_kib,
            "windows": [
                {
                    "part": w.part, "name": w.name, "start_lba": w.start_lba,
                    "size_lbas": w.size_lbas, "start_byte": w.start_byte,
                    "size_bytes": w.size_bytes, "role": w.role,
                    "stock_source_member": w.stock_source_member,
                    "evidence": w.evidence,
                }
                for w in self.windows
            ],
            "writable_window_names": list(self.writable_window_names),
            "preserved_window_names": list(self.preserved_window_names),
            "forbidden_regions": list(self.forbidden_regions),
            "cimg_destination_lbas": dict(self.cimg_destination_lbas),
            "stock_update_semantics": list(self.stock_update_semantics),
            "stock_update_script_sha256": self.stock_update_script_sha256,
            "stock_update_script": STOCK_UPDATE_SCRIPT_RELATIVE_PATH,
            "requirements": list(self.requirements),
        }


def cv1835_artifact_contract() -> Cv1835ArtifactContract:
    """Return the pinned artifact contract (pure data; no I/O)."""
    return Cv1835ArtifactContract()


# --------------------------------------------------------------------------
# CIMG v1 framing verification (framing facts pinned from held bytes)
# --------------------------------------------------------------------------


def verify_cimg_framing(payload: bytes, *, member: str) -> dict:
    """Verify CIMG v1 framing of a payload and return its declared facts.

    Framing pinned from the held recovery bundles (see
    ``cv1835_bcb100_variant_evidence._parse_cimg``): magic ``CIMG``,
    version=1, header_size=64, image_count=1, ASCII image name at 20:64,
    one little-endian entry at 0x40 (type 1, payload size, destination LBA,
    CRC32 of the inner payload), zero reserved bytes 0x50:0x80, payload at
    0x80.  gpt.img is recognized ONLY to refuse it.
    """
    if len(payload) < _CIMG_HEADER_BYTES or payload[:4] != b"CIMG":
        raise CvEmmcTransactionError(f"{member} is not a CIMG v1 image")
    version, header_size, image_count, container_size = _unpack_le4(payload, 4)
    if (version, header_size, image_count) != (1, 64, 1):
        raise CvEmmcTransactionError(f"{member} CIMG header values differ")
    if container_size != len(payload) - header_size:
        raise CvEmmcTransactionError(f"{member} CIMG container length differs")
    raw_name = payload[20:64].split(b"\x00", 1)[0]
    try:
        image_name = raw_name.decode("ascii")
    except UnicodeDecodeError as exc:
        raise CvEmmcTransactionError(f"{member} CIMG name is not ASCII") from exc
    entry_type, payload_size, destination_lba, expected_crc = _unpack_le4(payload, 0x40)
    if entry_type != 1:
        raise CvEmmcTransactionError(f"{member} CIMG entry type differs")
    if payload_size != len(payload) - _CIMG_HEADER_BYTES:
        raise CvEmmcTransactionError(f"{member} CIMG payload length differs")
    if any(payload[0x50:0x80]):
        raise CvEmmcTransactionError(f"{member} CIMG reserved bytes are not zero")
    inner = memoryview(payload)[_CIMG_HEADER_BYTES:]
    observed_crc = zlib.crc32(inner) & 0xFFFFFFFF
    if observed_crc != expected_crc:
        raise CvEmmcTransactionError(f"{member} CIMG CRC32 differs")
    if image_name == "gpt":
        raise CvEmmcTransactionError(
            "CIMG declares the gpt image: GPT application is a forbidden "
            "boot-chain write for this transaction"
        )
    declared = {
        "member": member,
        "image_name": image_name,
        "destination_lba": destination_lba,
        "payload_size": payload_size,
        "crc32": f"{expected_crc:08x}",
        "inner_sha256": hashlib.sha256(inner).hexdigest(),
    }
    expected_lba = {"kernel": 8192, "minerfs": 43008, "sig": 108544}.get(image_name)
    if expected_lba is None:
        raise CvEmmcTransactionError(
            f"{member} CIMG image name {image_name!r} has no writable slot"
        )
    if destination_lba != expected_lba:
        raise CvEmmcTransactionError(
            f"{member} CIMG destination LBA {destination_lba} differs from "
            f"the pinned window {expected_lba}"
        )
    return declared


def _unpack_le4(payload: bytes, offset: int) -> tuple:
    return struct.unpack_from("<IIII", payload, offset)


def _partition_payload(window: CvEmmcWindow, source: bytes) -> bytes:
    wrapped = source.startswith(b"CIMG")
    payload_size = len(source) - (_CIMG_HEADER_BYTES if wrapped else 0)
    if payload_size > window.size_bytes:
        raise CvEmmcTransactionError(
            f"payload for {window.name} is {payload_size} bytes but window "
            f"{window.part} is {window.size_bytes} bytes"
        )
    if wrapped:
        declared = verify_cimg_framing(source, member=window.name)
        if declared["image_name"] != window.name:
            raise CvEmmcTransactionError(
                f"CIMG image role {declared['image_name']!r} differs from artifact window {window.name!r}"
            )
        source = source[_CIMG_HEADER_BYTES:]
    elif payload_size % SECTOR:
        raise CvEmmcTransactionError(f"payload for {window.name} is not 512-byte sector aligned")
    if not source:
        raise CvEmmcTransactionError(f"payload for {window.name} is empty")
    return source


def _sector_pad(data: bytes, fill: str) -> bytes:
    return data + bytes([int(fill, 16)]) * (-len(data) % SECTOR)


# --------------------------------------------------------------------------
# DCENT install artifact (the thing the transaction applies)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class CvInstallArtifact:
    """A DCENT_OS install/recovery artifact bound to the CV1835 eMMC windows.

    Payloads map 1:1 onto WRITABLE windows only.  A payload may be raw
    (manifest-bound) or CIMG v1 framed. The artifact binds the supplied bytes;
    a CIMG write uses only the verified inner payload.
    """

    model_key: str
    board_targets: frozenset
    subtype: str
    payloads: Mapping[str, bytes]  # window name -> payload bytes
    expected_dcent_fingerprint: str
    manifest_sha256: str

    def manifest(self) -> dict:
        return {
            "schema": ARTIFACT_SCHEMA,
            "platform": "cv",
            "soc": "cv1835",
            "model_key": self.model_key,
            "board_targets": sorted(self.board_targets),
            "subtype": self.subtype,
            "payloads": {
                name: {"sha256": _sha(data), "size": len(data)}
                for name, data in sorted(self.payloads.items())
            },
            "expected_dcent_fingerprint": self.expected_dcent_fingerprint,
        }

    def verified(self) -> "CvInstallArtifact":
        if _sha(_json(self.manifest())) != self.manifest_sha256:
            raise CvEmmcTransactionError(
                "install artifact manifest digest differs: wrong-artifact refusal"
            )
        writable = {w.name for w in WRITABLE_WINDOWS}
        if not self.payloads:
            raise CvEmmcTransactionError("install artifact carries no payloads")
        unknown = set(self.payloads) - writable
        if unknown:
            raise CvEmmcTransactionError(
                f"install artifact names non-writable or unknown windows "
                f"{sorted(unknown)}; boot chain and preserved windows are "
                "never installable"
            )
        if not self.model_key:
            raise CvEmmcTransactionError("artifact model_key must be exact")
        if not self.board_targets:
            raise CvEmmcTransactionError(
                "artifact must declare its exact board_targets"
            )
        foreign = self.board_targets - BOARD_TARGETS
        if foreign:
            raise CvEmmcTransactionError(
                f"artifact board_targets {sorted(foreign)} are not CV1835 targets"
            )
        if not self.subtype:
            raise CvEmmcTransactionError("artifact must bind the unit subtype")
        for name, data in self.payloads.items():
            _partition_payload(window_by_name(name), data)
        return self


def build_cv_install_artifact(
    *, model_key: str, board_targets: Sequence[str], subtype: str,
    payloads: Mapping[str, bytes], expected_dcent_fingerprint: str,
) -> CvInstallArtifact:
    artifact = CvInstallArtifact(
        model_key=model_key,
        board_targets=frozenset(board_targets),
        subtype=subtype,
        payloads=dict(payloads),
        expected_dcent_fingerprint=expected_dcent_fingerprint,
        manifest_sha256="",
    )
    return CvInstallArtifact(
        model_key=artifact.model_key,
        board_targets=artifact.board_targets,
        subtype=artifact.subtype,
        payloads=artifact.payloads,
        expected_dcent_fingerprint=artifact.expected_dcent_fingerprint,
        manifest_sha256=_sha(_json(artifact.manifest())),
    )


def build_cv_minerfs_startup_install_artifact(
    startup_payload: object,
    *, original_minerfs: bytes, original_minerfs_sha256: str,
    admitted_capacity_bytes: int, model_key: str, board_target: str,
    subtype: str, expected_dcent_fingerprint: str,
    expected_staged_entry_sha256: str | None = None,
) -> tuple[CvInstallArtifact, dict]:
    """Bridge original startup bytes to one minerfs transaction payload only.

    The caller supplies an independently admitted full p3 before-image and its
    digest/capacity. This pure byte binding neither admits a device/model nor
    proves the stock unpacker or installed runtime. The returned receipt must
    accompany the artifact; a future transport must rejoin its source digest
    to the transaction's independently captured p3 before-image before writing.
    """
    from dcent_toolbox.core.cv_overlay_package import (
        CvMinerfsStartupPayload, PayloadContractError,
        build_cv_minerfs_startup_payload,
    )

    window = window_by_name("minerfs")
    if (type(admitted_capacity_bytes) is not int
            or admitted_capacity_bytes != window.size_bytes):
        raise CvEmmcTransactionError("admitted p3 capacity differs from the registered transaction window")
    if type(original_minerfs) is not bytes or len(original_minerfs) != admitted_capacity_bytes:
        raise CvEmmcTransactionError("exact complete admitted p3 source bytes required")
    if (not isinstance(original_minerfs_sha256, str)
            or len(original_minerfs_sha256) != 64
            or any(c not in "0123456789abcdef" for c in original_minerfs_sha256)
            or _sha(original_minerfs) != original_minerfs_sha256):
        raise CvEmmcTransactionError("admitted p3 source digest differs")
    if (not isinstance(startup_payload, CvMinerfsStartupPayload)
            or type(startup_payload.image) is not bytes
            or type(startup_payload.manifest) is not dict):
        raise CvEmmcTransactionError("original startup payload and manifest required")
    manifest = dict(startup_payload.manifest)
    if (manifest.get("input_sha256") != original_minerfs_sha256
            or manifest.get("capacity_bytes") != admitted_capacity_bytes
            or manifest.get("board_target") != board_target):
        raise CvEmmcTransactionError("startup payload differs from the admitted p3 source/capacity/target binding")
    replacement = manifest.get("nonpadding_suffix_replaced_explicitly")
    if type(replacement) is not bool:
        raise CvEmmcTransactionError("startup suffix intent must remain explicit")
    try:
        canonical = build_cv_minerfs_startup_payload(
            original_minerfs, capacity_bytes=admitted_capacity_bytes,
            board_target=board_target, replace_existing_tail=replacement,
            expected_staged_entry_sha256=expected_staged_entry_sha256,
        )
    except PayloadContractError as error:
        raise CvEmmcTransactionError("admitted p3 startup payload cannot be reproduced") from error
    if startup_payload.image != canonical.image or manifest != canonical.manifest:
        raise CvEmmcTransactionError("startup image or manifest differs from the original source-derived candidate")
    padding = (-len(canonical.image)) % SECTOR
    padded = canonical.image + b"\xff" * padding
    if len(padded) > admitted_capacity_bytes:
        raise CvEmmcTransactionError("sector-aligned startup payload exceeds admitted p3 capacity")
    artifact = build_cv_install_artifact(
        model_key=model_key, board_targets=(board_target,), subtype=subtype,
        payloads={"minerfs": padded},
        expected_dcent_fingerprint=expected_dcent_fingerprint,
    ).verified()
    receipt = {
        "schema": "dcentos.cv-minerfs-startup-install-bridge.v1",
        "board_target": board_target,
        "source_minerfs_sha256": original_minerfs_sha256,
        "source_minerfs_bytes": len(original_minerfs),
        "admitted_capacity_bytes": admitted_capacity_bytes,
        "compact_startup_sha256": _sha(canonical.image),
        "compact_startup_bytes": len(canonical.image),
        "sector_padding_bytes": padding,
        "sector_padding_hex": "ff",
        "transaction_payload_sha256": _sha(padded),
        "transaction_payload_bytes": len(padded),
        "transaction_artifact_manifest_sha256": artifact.manifest_sha256,
        "startup_manifest": dict(canonical.manifest),
        "authorizes_execution": False,
        "authorizes_native_installation": False,
        "device_write_performed": False,
        "stock_startup_unpacking_qualified": False,
        "hardware_boot_or_mining_qualified": False,
        "remaining_integration": "first-party runtime staging, exact admitted storage transport and before-image rejoin, release package authentication, startup/boot observation",
    }
    return artifact, receipt


# --------------------------------------------------------------------------
# Install authority (EvidenceOnly posture; fail-closed against the matrix)
# --------------------------------------------------------------------------

#: Canonical ``install_authorization`` values that can mint a CV install
#: authority — the same admission set the install facts use
#: (``installer.py``) and ``install_risk.ADMITTED_TIERS``.  The canonical
#: vocabulary is exactly ``denied|lab_only|public_beta|production``;
#: ``lab_only`` and ``denied`` never authorize a persistent eMMC writer.
#: The literal ``"authorized"`` expected here before round 4 was never a
#: legal matrix value (REVIEW_BOOTSTRAP defect, closed): it made minting
#: unsatisfiable-by-construction and bypassable only by hand-built objects.
CV_ADMITTED_INSTALL_AUTHORIZATIONS = frozenset({"public_beta", "production"})

#: The canonical typed row field set (derived from the reader's own
#: dataclass so this module never duplicates the matrix schema).
_CV_ROW_FIELDS = frozenset(field.name for field in fields(HardwareEnablementRow))


class CvInstallAuthorityRefused(ValueError):
    """Raised when the enablement matrix does not authorize a CV install."""


def _validate_authority_binding(
    board_target: str, matrix_row_snapshot: Mapping, matrix_row_sha256: str
) -> None:
    """Fail-closed validation of one authority's bound policy row.

    The snapshot must be EXACTLY one canonical enablement-matrix row (the
    typed ``HardwareEnablementRow`` field set, all facets present), the
    digest must bind it byte-for-byte, and the promotion facets must hold:
    cvitek family, an admitted ``install_authorization`` tier, and the
    derived ``persistent_update_allowed`` writer facet.  A stale literal
    (``"authorized"``), a truncated hand-made row, a foreign-family row, or
    a tampered digest all refuse — a journal can only ever record a policy
    the canonical reader itself could have emitted.
    """
    if not isinstance(matrix_row_snapshot, Mapping):
        raise CvInstallAuthorityRefused(
            "authority matrix row snapshot must be a mapping"
        )
    observed_fields = frozenset(str(key) for key in matrix_row_snapshot)
    if observed_fields != _CV_ROW_FIELDS:
        missing = sorted(_CV_ROW_FIELDS - observed_fields)
        unknown = sorted(observed_fields - _CV_ROW_FIELDS)
        raise CvInstallAuthorityRefused(
            "authority snapshot is not a canonical enablement-matrix row "
            f"(missing={missing}, unknown={unknown})"
        )
    if matrix_row_snapshot["board_target"] != board_target:
        raise CvInstallAuthorityRefused(
            "authority board_target differs from its matrix row snapshot: "
            f"{matrix_row_snapshot['board_target']!r} != {board_target!r}"
        )
    if matrix_row_snapshot["family"] != "cvitek":
        raise CvInstallAuthorityRefused(
            "authority matrix row family is not cvitek: "
            f"{matrix_row_snapshot['family']!r}"
        )
    tier = matrix_row_snapshot["install_authorization"]
    if tier not in CV_ADMITTED_INSTALL_AUTHORIZATIONS:
        raise CvInstallAuthorityRefused(
            f"authority matrix row install_authorization={tier!r} is not an "
            f"admitted tier {sorted(CV_ADMITTED_INSTALL_AUTHORIZATIONS)}; "
            "CV remains EvidenceOnly under denied/lab_only policy"
        )
    if matrix_row_snapshot["persistent_update_allowed"] is not True:
        raise CvInstallAuthorityRefused(
            "authority matrix row lacks the derived persistent_update_allowed "
            "writer facet; an admitted tier alone never authorizes a "
            "persistent eMMC write"
        )
    if not isinstance(matrix_row_sha256, str) or matrix_row_sha256 != _sha(
        _json(dict(matrix_row_snapshot))
    ):
        raise CvInstallAuthorityRefused(
            "authority digest does not bind its matrix row snapshot"
        )


@dataclass(frozen=True)
class CvInstallAuthority:
    """Operator-minted admission for ONE CV1835 install transaction.

    Minted ONLY by :func:`mint_cv_install_authority` from a promoted row of
    a canonical enablement matrix.  At HEAD every registered ``cv1835-*``
    row carries ``install_authorization: "denied"``, so minting refuses and
    the whole lane stays EvidenceOnly.  The binding invariant (full typed
    row snapshot + digest + admitted facets) is enforced by the constructor
    AND re-checked at every transaction entry via
    :meth:`validate_binding`, so no hand-built, stale-vocabulary or
    tampered authority object can reach a mutation.
    """

    board_target: str
    matrix_row_snapshot: Mapping
    matrix_row_sha256: str
    evidence_ids: tuple
    schema: str = AUTHORITY_SCHEMA

    def __post_init__(self) -> None:
        _validate_authority_binding(
            self.board_target, self.matrix_row_snapshot, self.matrix_row_sha256
        )

    def validate_binding(self) -> None:
        """Re-validate the bound row at a use site (gate-time re-check).

        Constructor-equivalent: recomputes the snapshot digest and re-derives
        the promotion facets, so an authority mutated after minting (frozen-
        dataclass bypass, journal tamper, foreign deepcopy) refuses exactly
        like a hand-built one.
        """
        _validate_authority_binding(
            self.board_target, self.matrix_row_snapshot, self.matrix_row_sha256
        )


def mint_cv_install_authority(
    matrix_path: Path, board_target: str, *, evidence_ids: Sequence[str] = ()
) -> CvInstallAuthority:
    """Mint an install authority from a PROMOTED canonical matrix row.

    The matrix is read ONLY through the canonical strict reader
    (:func:`dcentos_install_matrix.load_enablement_matrix` +
    :func:`policy_for`); an unreadable, malformed or schema-drifted matrix
    refuses fail-closed instead of being hand-parsed here.  The row must
    carry the canonical typed facets:

    * ``family == "cvitek"``;
    * ``install_authorization`` in ``{public_beta, production}``
      (``lab_only``/``denied`` never authorize a persistent eMMC writer);
    * the derived ``persistent_update_allowed`` writer facet — which the
      canonical reader itself cross-checks against ``update_maturity``,
      ``artifact_kind == "sysupgrade"`` and a sysupgrade
      ``update_mechanism``, so a row that merely relabels its tier cannot
      satisfy it.

    The full typed row snapshot is digested into the authority so the
    transaction journal records exactly which policy granted the run.
    """
    if board_target not in BOARD_TARGETS:
        raise CvInstallAuthorityRefused(
            f"board_target {board_target!r} is not a CV1835 target"
        )
    try:
        rows = load_enablement_matrix(Path(matrix_path))
    except EnablementMatrixError as exc:
        raise CvInstallAuthorityRefused(
            f"enablement matrix unusable (fail-closed): {exc}"
        ) from exc
    row = policy_for(board_target, rows)
    if row is None:
        raise CvInstallAuthorityRefused(
            f"enablement matrix holds 0 rows for {board_target}"
        )
    if (row.family != "cvitek"
            or row.install_authorization not in CV_ADMITTED_INSTALL_AUTHORIZATIONS
            or row.persistent_update_allowed is not True):
        raise CvInstallAuthorityRefused(
            f"enablement matrix row for {board_target} is not promoted for "
            f"install (install_authorization={row.install_authorization!r}, "
            f"family={row.family!r}, persistent_update_allowed="
            f"{row.persistent_update_allowed!r}); CV remains EvidenceOnly "
            "under denied/lab_only policy"
        )
    snapshot = {field.name: getattr(row, field.name) for field in fields(row)}
    return CvInstallAuthority(
        board_target=board_target,
        matrix_row_snapshot=snapshot,
        matrix_row_sha256=_sha(_json(dict(snapshot))),
        evidence_ids=tuple(evidence_ids),
    )


# --------------------------------------------------------------------------
# Transport adapter seam
# --------------------------------------------------------------------------


@runtime_checkable
class CvEmmcAdapter(Protocol):
    """The on-unit transport the transaction drives (desk-model or real).

    The production transport (root-runtime SSH helper, recovery-media boot
    session, or a future proven cvi_burn contract) is integration work; the
    fault-injection desk model in ``tests/cv_emmc_model.py`` implements this
    same protocol.  Every method is fail-closed by contract: writes to the
    GPT region, non-writable windows, or the eMMC boot partitions refuse.
    """

    def identity(self) -> dict: ...
    # board_target/model/model_key/platform/subtype/soc/emmc_device/emmc_size_bytes

    def gpt_partitions(self) -> list: ...
    # [{name, start_lba, size_lbas}, ...] as observed on the unit

    def capture_window(self, part: str) -> LbaSparseImage: ...

    def discard_window(self, part: str) -> str: ...
    # blkdiscard seam; returns the OBSERVED erased fill token ("0x00"/"0xff")

    def write_window(self, part: str, image: LbaSparseImage) -> None: ...
    # dd seam: writes EXACTLY the explicit sectors; implicit sectors untouched

    def observe_running_identity(self) -> dict: ...
    # {fw_info: {...}, subtype: str} read from the running root

    def observed_host_key(self) -> str: ...


# --------------------------------------------------------------------------
# Durable journal + workspace (power-loss safe publication)
# --------------------------------------------------------------------------


def _read_file(path: Path, maximum: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise CvEmmcTransactionError(f"regular file required: {path.name}")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if not 0 < len(data) <= maximum:
        raise CvEmmcTransactionError(f"file out of bounds: {path.name}")
    return data


def _sync_directory(path: Path) -> None:
    if os.name == "posix":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _create(path: Path, data: bytes) -> None:
    """Publish via hard link: a power cut can strand a temp file but never
    expose a partial record, and never replaces an existing claim."""
    temporary = path.parent / (".pending-" + str(uuid.uuid4()))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path)
        _sync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


class Journal:
    """Hash-chained event log; readers validate the full chain."""

    def __init__(self, directory: Path):
        self.directory = directory

    def history(self) -> list:
        events, previous = [], "0" * 64
        for number, path in enumerate(sorted(self.directory.glob("event-*.json"))):
            if path.name != f"event-{number:06d}.json":
                raise CvEmmcTransactionError("transaction journal sequence differs")
            raw = _read_file(path, 1 << 20)
            item = json.loads(raw)
            if (not isinstance(item, dict)
                    or item.get("previous_sha256") != previous):
                raise CvEmmcTransactionError("transaction journal chain differs")
            previous = _sha(raw)
            events.append(item)
        return events

    def states(self) -> list:
        return [event["state"] for event in self.history()]

    def append(self, state: str, detail: dict | None = None) -> None:
        history = self.history()
        if len(history) >= MAX_EVENTS:
            raise CvEmmcTransactionError("bounded transaction journal exhausted")
        previous = (
            _sha(_read_file(self.directory / f"event-{len(history) - 1:06d}.json",
                            1 << 20))
            if history else "0" * 64
        )
        _create(self.directory / f"event-{len(history):06d}.json",
                _json({"state": state, "previous_sha256": previous,
                       "detail": detail or {}}))


def _load_prepared(workspace: Path) -> dict:
    prepared = json.loads(_read_file(workspace / "prepared.json", 1 << 20).decode())
    if prepared.get("schema") != TRANSACTION_SCHEMA:
        raise CvEmmcTransactionError("prepared transaction schema differs")
    required = {
        "schema", "identity", "artifact_manifest_sha256", "payloads",
        "before", "gpt_rows", "host_key", "expected_dcent_fingerprint",
        "subtype", "board_target",
    }
    if set(prepared) - {"source_lengths"} != required:
        raise CvEmmcTransactionError("prepared transaction fields differ")
    lengths = prepared.get("source_lengths", {})
    if type(lengths) is not dict or not set(lengths) <= set(prepared["payloads"]):
        raise CvEmmcTransactionError("prepared CIMG source lengths differ")
    for name in prepared["payloads"]:
        window = window_by_name(name)
        if name in lengths:
            length = lengths[name]
            if type(length) is not int or not _CIMG_HEADER_BYTES < length <= window.size_bytes + _CIMG_HEADER_BYTES:
                raise CvEmmcTransactionError(f"prepared CIMG source length differs: {name}")
        _load_payload(prepared, workspace, window)
    if set(prepared["before"]) != {window.part for window in CV1835_EMMC_WINDOWS}:
        raise CvEmmcTransactionError("prepared backup roster differs")
    for part, digest in prepared["before"].items():
        if LbaSparseImage.verified_digest(workspace / "before" / part) != digest:
            raise CvEmmcTransactionError(f"retained before-image changed: {part}")
    return prepared


# --------------------------------------------------------------------------
# Gates (all fire BEFORE the first mutation)
# --------------------------------------------------------------------------


def _identity_gate(adapter: CvEmmcAdapter, artifact: CvInstallArtifact) -> dict:
    observed = adapter.identity()
    for key in ("board_target", "model", "model_key", "platform",
                "subtype", "soc", "emmc_device", "emmc_size_bytes"):
        if key not in observed:
            raise CvEmmcTransactionError(f"adapter identity missing field: {key}")
    if observed["board_target"] not in BOARD_TARGETS:
        raise CvEmmcTransactionError(
            f"board_target {observed['board_target']!r} is not a CV1835 "
            "target; refusing before any mutation"
        )
    if observed["platform"] != "cv" or observed["soc"] != "cv1835":
        raise CvEmmcTransactionError(
            "platform/SoC identity is not cv/cv1835; refusing"
        )
    if int(observed["emmc_size_bytes"]) != EMMC_SIZE_BYTES:
        raise CvEmmcTransactionError(
            f"eMMC witness is {observed['emmc_size_bytes']} bytes; the held "
            f"topology pins exactly {EMMC_SIZE_BYTES} bytes "
            f"({EMMC_SIZE_KIB} KiB); refusing"
        )
    if observed["board_target"] not in artifact.board_targets:
        raise CvEmmcTransactionError(
            "artifact board_targets do not include the observed unit: "
            "mixed-identity refusal before any mutation"
        )
    running = adapter.observe_running_identity()
    fw_info = running.get("fw_info") or {}
    if (fw_info.get("platform") != "cv"
            or fw_info.get("model") != observed["model_key"]):
        raise CvEmmcTransactionError(
            "running fw-info does not confirm the cv platform/model identity"
        )
    if str(running.get("subtype")) != observed["subtype"]:
        raise CvEmmcTransactionError(
            "running /etc/subtype differs from the adapter identity"
        )
    return observed


def _gpt_gate(adapter: CvEmmcAdapter) -> list:
    rows = adapter.gpt_partitions()
    if not _windows_agree_with_contract(rows):
        raise CvEmmcTransactionError(
            "observed GPT partition rows differ from the pinned CV1835 "
            "topology (repartitioned or foreign layout); refusing before "
            "any mutation"
        )
    return [dict(row) for row in rows]


def _check_reboot_boundary_host_key(prepared: dict, adapter: CvEmmcAdapter,
                                    journal: Journal) -> str:
    """Host-key continuity: changes are only acceptable across a recorded
    reboot boundary; a key change with no recorded boundary is a refusal,
    never a silent re-pin."""
    current = adapter.observed_host_key()
    if current == prepared["host_key"]:
        return current
    states = journal.states()
    if "dcent_installed_boot_pending" not in states:
        raise CvEmmcTransactionError(
            "host key changed without a recorded reboot boundary; refusing"
        )
    journal.append("host_key_repinned_after_recorded_reboot", {})
    return current


def _authority_gate(authority: CvInstallAuthority | None,
                    prepared_board_target: str | None) -> None:
    if authority is None:
        raise CvEmmcTransactionError(
            "no CV install authority supplied: the enablement matrix row is "
            "denied at HEAD and no CV runtime/storage admission exists; "
            "refusing before any contact or mutation"
        )
    # Gate-time re-validation of the bound policy row (digest + facets): a
    # hand-built, stale-vocabulary or post-mint tampered authority refuses
    # here exactly like it would at the constructor.
    authority.validate_binding()
    target = authority.board_target
    if prepared_board_target is not None and target != prepared_board_target:
        raise CvEmmcTransactionError(
            "authority board_target differs from the transaction unit"
        )


# --------------------------------------------------------------------------
# Phase 1: prepare (READ-ONLY observe + capture; zero mutations)
# --------------------------------------------------------------------------


def prepare_install_transaction(adapter: CvEmmcAdapter, artifact: CvInstallArtifact,
                                workspace: Path,
                                authority: CvInstallAuthority | None = None) -> dict:
    """Read-only preparation: gates, factory capture, payload staging.

    Contacts the adapter for reads ONLY.  No window is discarded, written,
    or otherwise mutated.  The authority (when the caller passes one) is
    bound into the prepared record; execution re-checks it against the
    journal.
    """
    artifact = artifact.verified()
    _authority_gate(authority, None)
    observed = _identity_gate(adapter, artifact)
    gpt_rows = _gpt_gate(adapter)
    if observed["model_key"] != artifact.model_key:
        raise CvEmmcTransactionError(
            f"artifact model_key {artifact.model_key!r} differs from the "
            f"observed unit {observed['model_key']!r}"
        )
    if observed["subtype"] != artifact.subtype:
        raise CvEmmcTransactionError(
            "artifact subtype differs from the observed unit subtype"
        )

    try:
        workspace.mkdir(mode=0o700, parents=True)
        (workspace / "before").mkdir(mode=0o700)
        (workspace / "source").mkdir(mode=0o700)
    except FileExistsError as exc:
        raise CvEmmcTransactionError(
            "workspace already holds a transaction"
        ) from exc
    journal = Journal(workspace)
    if journal.history():
        raise CvEmmcTransactionError("workspace already holds a transaction journal")

    before = {}
    for window in CV1835_EMMC_WINDOWS:
        image = adapter.capture_window(window.part)
        if image.size_lbas != window.size_lbas:
            raise CvEmmcTransactionError(
                f"captured {window.part} geometry differs from the pinned window"
            )
        before[window.part] = image.store(workspace / "before" / window.part)
    payloads, source_lengths = {}, {}
    for name, data in artifact.payloads.items():
        if data.startswith(b"CIMG"):
            source_lengths[name] = len(data)
        image = LbaSparseImage.from_bytes(_sector_pad(data, "0xff"), fill="0xff")
        payloads[name] = image.store(workspace / "source" / name)

    prepared = {
        "schema": TRANSACTION_SCHEMA,
        "identity": dict(observed),
        "artifact_manifest_sha256": artifact.manifest_sha256,
        "payloads": payloads,
        "before": before,
        "gpt_rows": gpt_rows,
        "host_key": adapter.observed_host_key(),
        "expected_dcent_fingerprint": artifact.expected_dcent_fingerprint,
        "subtype": artifact.subtype,
        "board_target": observed["board_target"],
    }
    if source_lengths:
        prepared["source_lengths"] = source_lengths
    _create(workspace / "prepared.json", _json(prepared))
    journal.append("prepared", {
        "board_target": observed["board_target"],
        "payloads": sorted(payloads),
        "authority_row_sha256": (authority.matrix_row_sha256 if authority else ""),
        "authority_install_authorization": (
            authority.matrix_row_snapshot.get("install_authorization")
            if authority else ""
        ),
        "sig_payload": "sig" in payloads,
    })
    return {
        "state": "prepared",
        "proof_ladder_state": PROOF_PREPARED,
        "board_target": observed["board_target"],
        "payloads": sorted(payloads),
        "preserved_windows": [w.part for w in PRESERVED_WINDOWS],
        "mutations_performed": 0,
    }


# --------------------------------------------------------------------------
# Phase 2: execute (discard -> write -> independent readback, per window)
# --------------------------------------------------------------------------


def _read_window_state(adapter: CvEmmcAdapter, prepared: dict,
                       window: CvEmmcWindow) -> LbaSparseImage:
    image = adapter.capture_window(window.part)
    if image.size_lbas != window.size_lbas:
        raise CvEmmcTransactionError(f"captured {window.part} geometry differs")
    return image


def _verify_destinations(adapter: CvEmmcAdapter, prepared: dict,
                         journal: Journal, *, mode: str) -> set:
    """Recheck every window against the state the journal says it is in.

    Preserved windows must always match their before-images (any change is
    foreign tampering and refuses).  Writable windows must match the bytes
    their latest journal phase committed (pending -> before-image,
    restore-verified -> before-image, install-verified -> staged payload);
    torn windows are the legitimate mid-interruption state and are returned
    for re-driving. Restore includes only attempted writes and skips extents
    that already returned to their verified before-images.
    """
    phases = _window_phases(journal.history())
    payload_names = set(prepared["payloads"])  # keyed by window NAME
    preserved = {w.part for w in PRESERVED_WINDOWS}
    pending: set = set()
    for window in CV1835_EMMC_WINDOWS:
        current = _read_window_state(adapter, prepared, window)
        window_mode, phase, fill, partition_payload = phases.get(window.part, ("install", "pending", None, False))
        if window.name not in payload_names:
            # Older versions rewrote unstaged writable windows during restore.
            # Finish a logged, torn legacy restore from its saved before-image.
            if mode == "restore" and window.role == "writable" and (window_mode, phase) == ("restore", "torn"):
                pending.add(window.part)
                continue
            # Preserved windows must ALWAYS equal their before-images.  A
            # writable window with no attempted write has the same invariant.
            if current.logical_sha256() != prepared["before"][window.part]:
                if window.part in preserved:
                    raise CvEmmcTransactionError(
                        f"preserved window {window.part} changed since "
                        "preparation; refusing before any further mutation"
                    )
                raise CvEmmcTransactionError(
                    f"writable window {window.part} has no staged payload "
                    "but changed since preparation; refusing"
                )
            continue
        if phase == "torn":
            pending.add(window.part)  # expected mid-interruption state
            continue
        if window_mode == "restore" or phase == "pending":
            if current.logical_sha256() != prepared["before"][window.part]:
                raise CvEmmcTransactionError(
                    f"window {window.part} does not match its {window_mode} {phase} "
                    "state; refusing before any further mutation"
                )
        else:  # write-verified in its mode: compare the exact window state
            source, payload = _load_payload(prepared, journal.directory, window)
            legacy_wrapper = not partition_payload and source.startswith(b"CIMG")
            verified_bytes = source if legacy_wrapper else payload
            if not current.equals(_expected_readback(verified_bytes, fill or "0xff", window)):
                raise CvEmmcTransactionError(
                    f"window {window.part} does not match its {window_mode} {phase} "
                    "state; refusing before any further mutation"
                )
            if legacy_wrapper:
                pending.add(window.part)
        next_phase = "verified" if mode == "restore" else "pending"
        if window_mode == "install" and phase == next_phase:
            pending.add(window.part)
    journal.append("destination_recheck_passed",
                   {"windows_to_write": sorted(pending)})
    return pending


def _window_phases(events: list) -> dict:
    """Latest phase per window part from the journal EVENTS.

    Install writes journal ``window_<part>_*`` events; restore (rollback)
    writes ``restore_<part>_*`` events.  The LATEST event for a window
    decides its phase, so an interrupted restore is resumable as a restore
    and never misread by install-phase checks (and vice versa).  The
    discard-observed fill and partition-payload marker identify the bytes
    that completed readback, including historical writes of CIMG wrappers.
    """
    phases: dict = {}
    for event in events:
        state = event.get("state", "")
        detail = event.get("detail") or {}
        for prefix, mode in (("window_", "install"), ("restore_", "restore")):
            if state.startswith(prefix) and state.endswith("_write_started"):
                phases[state[len(prefix):-len("_write_started")]] = (
                    mode, "torn", None, False)
            elif state.startswith(prefix) and state.endswith("_write_verified"):
                phases[state[len(prefix):-len("_write_verified")]] = (
                    mode, "verified", detail.get("fill", "0xff"), detail.get("partition_payload") is True)
    return phases


def _expected_readback(payload: bytes, fill: str, window: CvEmmcWindow) -> LbaSparseImage:
    """The exact image a correct write must read back: the payload prefix
    plus the erased tail at the discard-observed fill (stock blkdiscard+dd
    semantics; the tail is NEVER assumed to be any particular value)."""
    written = LbaSparseImage.from_bytes(_sector_pad(payload, fill), fill=fill)
    if written.size_lbas == window.size_lbas:
        return written
    return LbaSparseImage(size_lbas=window.size_lbas, sector=SECTOR,
                          sectors=dict(written.sectors), fill=fill)


def _write_window(adapter: CvEmmcAdapter, journal: Journal, window: CvEmmcWindow,
                  payload: bytes, *, prefix: str) -> None:
    """Drive one window with stock blkdiscard+dd semantics, then observe it
    back: payload prefix byte-equal, tail equal to the discard-observed
    erased fill.  A mismatch never continues toward completion."""
    journal.append(f"{prefix}_{window.part}_write_started",
                   {"window": window.name})
    fill = adapter.discard_window(window.part)
    if fill not in ERASED_FILL_TOKENS:
        raise CvEmmcTransactionError(
            f"discard receipt for {window.part} reports unknown erased fill "
            f"{fill!r}; refusing to assume the tail state"
        )
    expected = _expected_readback(payload, fill, window)
    adapter.write_window(window.part, expected)
    observed = adapter.capture_window(window.part)
    if observed.fill != fill:
        raise CvEmmcTransactionError(
            f"readback of {window.part} disagrees with the discard-observed "
            "erased fill"
        )
    if not observed.equals(expected):
        raise CvEmmcTransactionError(
            f"independent readback of {window.part} differs from the "
            "written payload (prefix or erased tail)"
        )
    detail = {"window": window.name, "fill": fill}
    if prefix == "window":
        detail["partition_payload"] = True
    journal.append(f"{prefix}_{window.part}_write_verified", detail)


def _load_payload(prepared: dict, workspace: Path, window: CvEmmcWindow) -> tuple[bytes, bytes]:
    image = LbaSparseImage.load(workspace / "source" / window.name,
                                expected_sha256=prepared["payloads"][window.name],
                                max_lbas=window.size_lbas + 1)
    stored = image.read()
    length = prepared.get("source_lengths", {}).get(window.name)
    source = stored
    if length is not None:
        source = stored[:length]
        if (len(source) != length or not source.startswith(b"CIMG")
                or _sector_pad(source, "0xff") != stored):
            raise CvEmmcTransactionError(f"retained CIMG source length or padding differs: {window.name}")
    return source, _partition_payload(window, source)


def _legacy_cimg_written(prepared: dict, workspace: Path, history: list) -> bool:
    phases = _window_phases(history)
    for window in WRITABLE_WINDOWS:
        mode, phase, _, partition_payload = phases.get(window.part, (None, None, None, False))
        if window.name in prepared["payloads"] and (mode, phase) == ("install", "verified") and not partition_payload:
            source, _ = _load_payload(prepared, workspace, window)
            if source.startswith(b"CIMG"):
                return True
    return False


def _load_before(prepared: dict, journal: Journal, part: str) -> LbaSparseImage:
    return LbaSparseImage.load(journal.directory / "before" / part,
                               expected_sha256=prepared["before"][part])


def _drive_install_or_restore(adapter: CvEmmcAdapter, prepared: dict,
                              journal: Journal, *, mode: str) -> dict:
    """The drive loop shared by install execution, resume and rollback.

    ``mode="install"`` applies the staged payloads to the writable windows
    that still need them; ``mode="restore"`` writes the prepared
    before-images back into the affected windows (rollback). Both verify
    every write by independent readback.  Preserved windows are never
    written; there is deliberately NO env-flip phase (CV1835 single-slot
    eMMC has no held fw_setenv-style seam).
    """
    # PRE-WRITE refusal: a foreign change to any preserved window (or a
    # writable window whose committed state drifted) stops the attempt hard.
    pending = _verify_destinations(adapter, prepared, journal, mode=mode)
    # Count completed writes with independent readback in this invocation.
    verified_window_mutations = 0
    try:
        if mode == "restore":
            for window in WRITABLE_WINDOWS:
                if window.part not in pending:
                    continue
                before = _load_before(prepared, journal, window.part)
                _write_window(adapter, journal, window, before.read(),
                              prefix="restore")
                verified_window_mutations += 1
            journal.append("restored_factory_state_after_fault",
                           {"board_target": prepared["board_target"]})
            return {
                "state": "restored_factory_state_after_fault",
                "proof_ladder_state": PROOF_RESTORED_AFTER_FAULT,
                "board_target": prepared["board_target"],
                "mutations_performed": verified_window_mutations,
                "reboot_performed": False,
                "note": (
                    "factory windows restored and verified after a fault; "
                    "the failed install stays explicit"
                ),
            }
        for window in WRITABLE_WINDOWS:
            if window.part not in pending:
                continue  # already write-verified; rewriting adds nothing
            _, payload = _load_payload(prepared, journal.directory, window)
            _write_window(adapter, journal, window, payload, prefix="window")
            verified_window_mutations += 1
        journal.append("dcent_installed_boot_pending",
                       {"board_target": prepared["board_target"]})
        return {
            "state": "dcent_installed_boot_pending",
            "proof_ladder_state": PROOF_BOOT_PENDING,
            "board_target": prepared["board_target"],
            "mutations_performed": verified_window_mutations,
            "reboot_performed": False,
            "note": (
                "writable windows write-verified against the artifact; "
                "reboot is an operator action and is not install proof "
                "by itself"
            ),
        }
    except CvEmmcTransactionError as error:
        journal.append("attempt_failed", {"error": str(error), "mode": mode})
        if mode == "restore":
            journal.append("recovery_required", {"error": str(error)})
            return {
                "state": "recovery_required",
                "proof_ladder_state": PROOF_RECOVERY_REQUIRED,
                "error": str(error),
                "mutations_performed": verified_window_mutations,
                "reboot_performed": False,
            }
        restored = _drive_install_or_restore(adapter, prepared, journal,
                                             mode="restore")
        if restored["state"] == "restored_factory_state_after_fault":
            restored["error"] = str(error)
        else:
            restored["install_error"] = str(error)
        return restored
    # PowerLossInterrupt and transport exceptions deliberately propagate:
    # recovery belongs to resume_install_transaction against the journal.


def execute_install_transaction(adapter: CvEmmcAdapter, artifact: CvInstallArtifact,
                                workspace: Path, authority: CvInstallAuthority,
                                *, confirmed: bool = False) -> dict:
    """Drive the prepared install to ``dcent_installed_boot_pending``.

    Fail-closed: without a minted authority nothing runs; without
    ``confirmed`` (the CLI ``--yes`` gate) nothing mutates.
    """
    prepared = _load_prepared(workspace)
    journal = Journal(workspace)
    _authority_gate(authority, prepared["board_target"])
    _identity_gate(adapter, artifact)
    _gpt_gate(adapter)
    _check_reboot_boundary_host_key(prepared, adapter, journal)
    states = journal.states()
    if states[-1] not in ("prepared", "refused_before_write"):
        raise CvEmmcTransactionError(
            "transaction is not at its fresh prepared state; use "
            "resume_install_transaction"
        )
    if artifact.manifest_sha256 != prepared["artifact_manifest_sha256"]:
        raise CvEmmcTransactionError(
            "supplied artifact differs from the prepared transaction"
        )
    if not confirmed:
        journal.append("refused_before_write", {"reason": "confirmation_required"})
        return {
            "state": "refused_before_write",
            "proof_ladder_state": PROOF_REFUSED_BEFORE_WRITE,
            "error": "destructive install requires explicit confirmation (--yes)",
            "mutations_performed": 0,
            "reboot_performed": False,
        }
    return _drive_install_or_restore(adapter, prepared, journal, mode="install")


# --------------------------------------------------------------------------
# Phase 3: resume (every interruption point recovers here)
# --------------------------------------------------------------------------


def resume_install_transaction(adapter: CvEmmcAdapter, workspace: Path,
                               authority: CvInstallAuthority, *,
                               confirmed: bool = False) -> dict:
    """Recovery entry after ANY interruption (power loss, transport drop,
    torn window).  Re-observes identity, then finishes deterministically: a
    torn window is re-written from the staged payload, a verified window is
    left in place. A pending historical CIMG write can be corrected after
    checking its exact old bytes and obtaining confirmation."""
    prepared = _load_prepared(workspace)
    journal = Journal(workspace)
    _authority_gate(authority, prepared["board_target"])
    _identity_gate(adapter, _bound_artifact(prepared))
    _gpt_gate(adapter)
    _check_reboot_boundary_host_key(prepared, adapter, journal)
    history = journal.history()
    states = [event["state"] for event in history]
    if not states:
        raise CvEmmcTransactionError("no transaction journal to resume")
    pending_boot = states[-1] in ("dcent_installed_boot_pending", "dcent_boot_not_confirmed")
    settled = states[-1] in ("restored_factory_state_after_fault", "recovery_required", "dcent_boot_observed")
    if settled or (pending_boot and not _legacy_cimg_written(prepared, workspace, history)):
        return {
            "state": states[-1],
            "proof_ladder_state": _proof_for_state(states[-1]),
            "mutations_performed": 0,
            "reboot_performed": False,
            "note": "transaction already settled; nothing to resume",
        }
    if not confirmed:
        return {
            "state": "refused_before_write",
            "proof_ladder_state": PROOF_REFUSED_BEFORE_WRITE,
            "error": "resuming the destructive install requires confirmation",
            "mutations_performed": 0,
            "reboot_performed": False,
        }
    restore_required = any(
        event["state"].startswith("restore_")
        or (event["state"] == "attempt_failed" and event["detail"].get("mode") == "install")
        for event in history
    )
    mode = "restore" if restore_required else "install"
    journal.append("resume_started", {"from": states[-1], "mode": mode})
    return _drive_install_or_restore(adapter, prepared, journal, mode=mode)


def _bound_artifact(prepared: dict) -> CvInstallArtifact:
    """Reconstruct the verified artifact identity bound at prepare time.

    Only the identity/fingerprint fields are needed by the resume identity
    gate; payload bytes come from the workspace staging, not from here.
    """
    identity = prepared["identity"]
    return CvInstallArtifact(
        model_key=identity["model_key"],
        board_targets=frozenset({prepared["board_target"]}),
        subtype=prepared["subtype"],
        payloads={},
        expected_dcent_fingerprint=prepared["expected_dcent_fingerprint"],
        manifest_sha256=prepared["artifact_manifest_sha256"],
    )


def _proof_for_state(state: str) -> str:
    return {
        "dcent_installed_boot_pending": PROOF_BOOT_PENDING,
        "restored_factory_state_after_fault": PROOF_RESTORED_AFTER_FAULT,
        "recovery_required": PROOF_RECOVERY_REQUIRED,
        "dcent_boot_observed": PROOF_COMMIT_OBSERVED,
    }.get(state, PROOF_PREPARED)


# --------------------------------------------------------------------------
# Phase 4: explicit factory restoration + boot confirmation
# --------------------------------------------------------------------------


def restore_factory_state(adapter: CvEmmcAdapter, workspace: Path,
                          authority: CvInstallAuthority) -> dict:
    """Drive the restore path on demand (operator or automation choice).

    Writes the verified before-images back into windows affected by the
    transaction and resumes any earlier interrupted restore.
    """
    prepared = _load_prepared(workspace)
    journal = Journal(workspace)
    _authority_gate(authority, prepared["board_target"])
    _identity_gate(adapter, _bound_artifact(prepared))
    _gpt_gate(adapter)
    _check_reboot_boundary_host_key(prepared, adapter, journal)
    journal.append("restore_started", {})
    return _drive_install_or_restore(adapter, prepared, journal, mode="restore")


def confirm_dcent_boot(adapter: CvEmmcAdapter, workspace: Path, *,
                       observed_fingerprint: str) -> dict:
    """Record the post-reboot observation and reach install_committed.

    The fingerprint is OBSERVED by the caller from the rebooted unit — it
    is never fabricated here and never inferred from the unit merely
    answering on the network.  Accepted shares are NOT part of this proof.
    """
    prepared = _load_prepared(workspace)
    journal = Journal(workspace)
    history = journal.history()
    states = [event["state"] for event in history]
    if states[-1] not in ("dcent_installed_boot_pending",
                          "dcent_boot_not_confirmed"):
        raise CvEmmcTransactionError(
            "boot can only be confirmed after dcent_installed_boot_pending"
        )
    if _legacy_cimg_written(prepared, workspace, history):
        raise CvEmmcTransactionError("historical CIMG wrapper write requires confirmed resume or factory restore")
    current = adapter.observed_host_key()
    if current != prepared["host_key"]:
        journal.append("host_key_repinned_after_recorded_reboot", {})
    if observed_fingerprint != prepared["expected_dcent_fingerprint"]:
        journal.append("dcent_boot_not_confirmed", {
            "observed": observed_fingerprint,
            "expected": prepared["expected_dcent_fingerprint"],
        })
        return {
            "state": "dcent_boot_not_confirmed",
            "proof_ladder_state": PROOF_BOOT_PENDING,
            "error": (
                f"observed fingerprint {observed_fingerprint!r} is not the "
                "expected DCENT fingerprint "
                f"{prepared['expected_dcent_fingerprint']!r}; install not "
                "proven"
            ),
            "mutations_performed": 0,
            "reboot_performed": False,
        }
    observation = {
        "running_identity": adapter.observe_running_identity(),
        "host_key": current,
    }
    journal.append("dcent_boot_observed", observation)
    return {
        "state": "dcent_boot_observed",
        "proof_ladder_state": PROOF_COMMIT_OBSERVED,
        "boot_observation": observation,
        "mutations_performed": 0,
        "reboot_performed": False,
        "note": (
            "unit observed as DCENT after the operator power cycle; this is "
            "install-commit proof, not accepted-share or mining proof"
        ),
    }


# --------------------------------------------------------------------------
# Envelope entry (the no-contact refusal face of the lane)
# --------------------------------------------------------------------------


def execute_cv_install(
    *, adapter: CvEmmcAdapter | None = None,
    artifact: CvInstallArtifact | None = None,
    workspace: Path | None = None,
    authority: CvInstallAuthority | None = None,
    confirmed: bool = False,
) -> dict:
    """Honest envelope for the CV recovery/install lane.

    With no adapter, artifact, workspace and authority (the production
    state at HEAD: no CV runtime/storage admission exists and the matrix
    row is denied) this returns an explicit refusal envelope WITHOUT any
    exception, contact, or mutation.  With all four supplied it runs the
    desk-proven transaction through prepare + execute.
    """
    missing = [name for name, value in (
        ("transport adapter", adapter), ("install artifact", artifact),
        ("transaction workspace", workspace), ("install authority", authority),
    ) if value is None]
    if missing:
        return {
            "state": "refused_before_write",
            "proof_ladder_state": PROOF_REFUSED_BEFORE_WRITE,
            "device_contact": "none",
            "network_contact": "none",
            "reboot_performed": False,
            "mutations_performed": 0,
            "error": (
                "CV1835 recovery/install refuses at runtime authority; "
                "missing: " + ", ".join(missing)
            ),
            "note": (
                "no CV runtime/storage admission exists (R16 keeps the "
                "constructor fail-closed) and every cv1835-* enablement "
                "matrix row is install_authorization=denied; this lane is "
                "desk-complete and EvidenceOnly"
            ),
        }
    prepare_install_transaction(adapter, artifact, workspace,
                                authority=authority)
    return execute_install_transaction(adapter, artifact, workspace, authority,
                                       confirmed=confirmed)


# --------------------------------------------------------------------------
# Layer B: Reversible backup-first p3-only overlay lane (all 12 M1 selectors)
# --------------------------------------------------------------------------


def validate_reversible_p3_artifact(artifact: CvInstallArtifact) -> CvInstallArtifact:
    """Enforce the Layer B reversible p3-only overlay contract before any contact.

    Permits ONLY ``minerfs`` (``/dev/mmcblk0p3``, LBA 43008, 32 MiB) on an
    exact M1 selector target.  Strictly refuses ``kernel`` (RSA-locked
    ``mmcblk0p1`` / ``boot.emmc`` FIT), ``sig`` (``p4``), preserved windows
    (``p2``/``p5``/``p6``/``p7``), ``fip.bin``, ``gpt.img``, ``ramboot.itb``,
    and legacy collapsed board targets.
    """
    verified = artifact.verified()
    if not verified.board_targets <= M1_SELECTOR_BOARD_TARGETS:
        invalid = sorted(verified.board_targets - M1_SELECTOR_BOARD_TARGETS)
        raise CvEmmcTransactionError(
            "reversible p3 overlay requires exact M1 selector targets "
            f"(refusing legacy/non-M1 targets {invalid})"
        )
    payload_windows = set(verified.payloads)
    forbidden = payload_windows - set(REVERSIBLE_P3_OVERLAY_WRITABLE_WINDOWS)
    if forbidden or payload_windows != set(REVERSIBLE_P3_OVERLAY_WRITABLE_WINDOWS):
        raise CvEmmcTransactionError(
            "reversible p3 overlay permits ONLY p3/minerfs; refusing mutation of "
            f"boot-chain or non-p3 windows {sorted(forbidden)} "
            "(fip.bin, gpt.img, boot.emmc/mmcblk0p1, sig/p4, and preserved "
            "windows remain strictly untouched)"
        )
    for selector_target in sorted(verified.board_targets):
        expected_controller = EXACT_M1_SELECTORS[selector_target].controller
        if verified.subtype != expected_controller:
            raise CvEmmcTransactionError(
                f"reversible p3 overlay subtype {verified.subtype!r} differs from "
                f"controller {expected_controller!r} for {selector_target}"
            )
    return verified


def build_reversible_p3_overlay_artifact(
    *,
    selector_target: str,
    model_key: str,
    minerfs_payload: bytes,
    expected_dcent_fingerprint: str,
    subtype: str | None = None,
) -> CvInstallArtifact:
    """Build and verify a Layer B p3-only overlay artifact for an M1 selector."""
    if selector_target not in M1_SELECTOR_BOARD_TARGETS:
        raise CvEmmcTransactionError(
            f"reversible p3 overlay requires an exact M1 selector target, got {selector_target!r}"
        )
    expected_controller = EXACT_M1_SELECTORS[selector_target].controller
    bound_subtype = expected_controller if subtype is None else subtype
    if bound_subtype != expected_controller:
        raise CvEmmcTransactionError(
            f"subtype {bound_subtype!r} does not match controller {expected_controller!r} "
            f"for {selector_target}"
        )
    artifact = build_cv_install_artifact(
        model_key=model_key,
        board_targets=(selector_target,),
        subtype=bound_subtype,
        payloads={"minerfs": minerfs_payload},
        expected_dcent_fingerprint=expected_dcent_fingerprint,
    )
    return validate_reversible_p3_artifact(artifact)


def prepare_reversible_p3_overlay_transaction(
    adapter: CvEmmcAdapter,
    artifact: CvInstallArtifact,
    workspace: Path,
    authority: CvInstallAuthority | None = None,
) -> dict:
    """Backup-first preparation for a Layer B reversible p3-only overlay.

    Captures sparse before-images of all seven GPT windows BEFORE any write and
    enforces that only ``minerfs`` (``p3``) is staged — never ``fip.bin``,
    ``gpt.img``, ``mmcblk0p1`` (``boot.emmc``), or ``mmcblk0p4`` (``sig``).
    """
    verified = validate_reversible_p3_artifact(artifact)
    result = prepare_install_transaction(adapter, verified, workspace, authority=authority)
    result["lane"] = "reversible_p3_overlay"
    result["boot_chain_untouched"] = True
    result["p1_kernel_untouched"] = True
    result["p4_sig_untouched"] = True
    result["fip_and_gpt_forbidden"] = True
    return result


def execute_reversible_p3_overlay_transaction(
    adapter: CvEmmcAdapter,
    artifact: CvInstallArtifact,
    workspace: Path,
    authority: CvInstallAuthority,
    *,
    confirmed: bool = False,
) -> dict:
    """Execute a prepared Layer B p3-only overlay with full readback & rollback.

    Re-checks both the artifact and the prepared workspace so neither caller
    nor tampered disk state can ever touch ``p1`` (``boot.emmc``), ``p4``,
    ``gpt.img``, ``fip.bin``, or preserved windows.  Full factory rollback is
    always available via :func:`restore_factory_state`.
    """
    verified = validate_reversible_p3_artifact(artifact)
    prepared = _load_prepared(workspace)
    if set(prepared["payloads"]) != set(REVERSIBLE_P3_OVERLAY_WRITABLE_WINDOWS):
        raise CvEmmcTransactionError(
            "prepared workspace is not p3-only; refusing to touch boot-chain or non-p3 windows"
        )
    result = execute_install_transaction(
        adapter, verified, workspace, authority, confirmed=confirmed
    )
    result["lane"] = "reversible_p3_overlay"
    result["boot_chain_untouched"] = True
    result["p1_kernel_untouched"] = True
    result["p4_sig_untouched"] = True
    return result
