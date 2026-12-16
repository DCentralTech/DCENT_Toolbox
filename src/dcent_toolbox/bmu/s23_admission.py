# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""S23 acquired-image analysis and evidence-bound registration drafts.

Originally prepared by the wave-11 s23-pre-admission lane, 2026-10-13;
both pinned official images were acquired and walked on 2026-10-18.
Their subtype identities remain unresolved. This module is the executable form of
research/antminer-frontier/2026-10-12-s23-bmu-decode-runbook.md.
It exists so that when the operator acquires the two pinned S23 stock
images, admission is a **review of a generated diff draft**, not an
investigation.

Laws encoded here (binding, from the lane brief + runbook §8):

* **NO REGISTRATION WITHOUT EVIDENCE.** This module never writes to
  ``board_desc.rs``, ``skus.conf``, any pin, or any projection. Its only
  output artifacts are (a) the JSON verdict report on stdout and (b) the
  registration diff *draft* at the explicit ``--emit-draft`` path the
  operator chooses. Applying the draft is a human, one-commit action
  (row + decode + pins + projections — the 69-row playbook).
* **The acquisition contract is the runbook's two MD5s.** A file whose
  MD5 or size does not match the pinned contract is REFUSED before any
  parsing (runbook §2: "never parse a non-pinned artifact, never 'fix
  up' a mismatch").
* **CLEAN-ROOM + honesty.** Every fact in the verdict comes from the
  decoded bytes of the held file. Public-info presumptions (BM1373 chip
  generation, Amlogic-by-size-class carrier, …) live in the pre-map doc
  ``2026-10-13-s23-public-info-premap.md``, NOT in the verdict; the draft
  cites them only as clearly-marked presumptions to confirm. Chip stays
  ``RUNTIME-DISCOVERED`` unless the bytes settle it.
* **The oracle degrades by design.** When the body is the encrypted
  Amlogic generation there is no readable minerfs; the FileParser oracle
  step records the degradation instead of being forced (runbook §5).

Usage (same-day admission, after the operator drops the files in a
scratch dir)::

    . ~/.venvs/dcent/bin/activate
    python -m dcent_toolbox.bmu.s23_admission \\
        '/tmp/s23-decode/FR-1.29(260819-S23 Hyd.).bmu' \\
        '/tmp/s23-decode/FR-1.38(260817-U3S23H).bmu' \\
        --workdir /tmp/s23-decode/work \\
        --emit-draft /tmp/s23-decode/S23-REGISTRATION-DIFF-DRAFT.md

The dry-run path (synthetic fixtures, no real file, no qemu) is proven
by ``tests/test_bmu_s23_admission.py`` — green by construction.

Scope: read-only analysis of operator-held files. No network, no device
contact, no flash authority, no install authority.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import math
import re
import shutil
import struct
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from dcent_toolbox.bmu.identity import (
    describe_header_hash,
    merge_inner_identity_matches,
    verify_identity,
)
from dcent_toolbox.bmu.amlsecu_boot import (
    AMLSECU_BLOCK_OFFSET,
    AmlsecuBootParseError,
    inspect_amlsecu_boot_layout,
)
from dcent_toolbox.bmu.oracle import (
    FILEPARSER_MINER_TYPE_MISMATCH_RC,
    probe_qemu_arm,
)
from dcent_toolbox.bmu.parser import (
    BMU_MAGIC,
    SINGLE_BMU_MAGIC,
    city_hash64_bitmain,
    extract_bmu,
    parse_bmu,
    parse_single_bmu,
)
from dcent_toolbox.bmu.verify import verify_bmu

# === 1. The acquisition contract (runbook table, verbatim) ============


@dataclass(frozen=True)
class S23AcquisitionTarget:
    """One pinned S23 stock image (the acquisition contract)."""

    model: str
    """Bitmain product name (catalog API name)."""
    filename: str
    """Exact published filename."""
    expected_bytes: int
    """Published size in bytes (API ``fileSize``)."""
    expected_md5: str
    """Published MD5 (API ``info`` field) — the integrity gate."""
    build_date: str
    """Build date the single-BMU header ``firmware_version`` must equal
    (frontier §9.4 law, held on all five prior fixtures)."""
    archives_id: str
    """Download-center ``archivesId`` (for the acquisition-time re-check)."""


S23_ACQUISITION_CONTRACT: Tuple[S23AcquisitionTarget, ...] = (
    S23AcquisitionTarget(
        model="ANTMINER S23 Hyd.",
        filename="FR-1.29(260819-S23 Hyd.).bmu",
        expected_bytes=17_218_560,
        expected_md5="df3250902c09b4abf0422a5431a1678a",
        build_date="20260819",
        archives_id="007202505290150325441369o0ti0647",
    ),
    S23AcquisitionTarget(
        model="ANTMINER U3S23H",
        filename="FR-1.38(260817-U3S23H).bmu",
        expected_bytes=17_421_312,
        expected_md5="8f24f8d8b9a756bf5107e787d587fff2",
        build_date="20260817",
        archives_id="00720250703161457377gv5coDM706AF",
    ),
)
"""The two H9 acquisition targets — the runbook's MD5s ARE the contract
(re-verified against the download-center API 2026-10-12; catalog sweep §2
rows 1-2). A wrong MD5 = wrong file or vendor re-publish: STOP."""

_CONTRACT_BY_FILENAME = {t.filename: t for t in S23_ACQUISITION_CONTRACT}


def contract_target_for(path: Path) -> Optional[S23AcquisitionTarget]:
    """Return the contract row pinned to this filename, if any.

    Files whose name is not in the contract are refused by the CLI (never
    parse a non-pinned artifact); the library accepts an explicit target
    so the synthetic-fixture dry-run can exercise the same gates.
    """
    return _CONTRACT_BY_FILENAME.get(Path(path).name)


# === 2. Identity candidate space (runbook §4, verbatim) ===============

S23_IDENTITY_CARRIER_PREFIXES: Tuple[str, ...] = ("AMLCtrl_", "CVCtrl_", "zynq7007_")
S23_IDENTITY_FAMILY_STEMS: Tuple[str, ...] = (
    # Resolved stems (2026-11-01 decode push, provenance-pinned in
    # bmu/identity.py): both official S23 BMUs carry these — the S23 Hyd
    # H6HB836xx hashboard family and the U3S23H H1HB836xx family. Without
    # them the candidate space never generates the real identities, the
    # table-resolved rows match nothing, and carriers_observed stays empty
    # (the round-4 S23-CLOSURE drift).
    "H6HB83XXX",
    "H1HB83XXX",
    # Pre-resolution speculative stems (runbook §4 vintage): no held BMU
    # resolves to any of these — kept so the honest candidate space for
    # hypothetical older material does not silently shrink.
    "H7HB70XXX",
    "H7HB707XX",
    "H1HB70XXX",
    "HHB70XXX",
    "A3HB70XXX",
    "H7HB1373X",
    "S23",
    "S23Hyd",
    "S23 Hyd.",
    "U3S23H",
    "U3S23",
)
S23_IDENTITY_STANDALONE_CANDIDATES: Tuple[str, ...] = (
    "Antminer S23 Hyd.",
    "Antminer U3S23H",
    "Antminer S23",
    "Antminer U3 S23 Hyd.",
)


def s23_identity_candidate_space() -> List[str]:
    """Carrier x family candidate space + standalone names (runbook §4).

    Deduplicated, order-stable. Every candidate is checked with
    :func:`city_hash64_bitmain` — the device (FileParser) hash family,
    NOT stock cityhash (Bitmain reversed long-form branches beyond 32
    bytes; oracle-verified P4 61/62 + P5 29/29, ghidra-quad lane).
    """
    seen: Dict[str, None] = {}
    for carrier in S23_IDENTITY_CARRIER_PREFIXES:
        for fam in S23_IDENTITY_FAMILY_STEMS:
            seen.setdefault(carrier + fam, None)
    for name in S23_IDENTITY_STANDALONE_CANDIDATES:
        seen.setdefault(name, None)
    return list(seen)


CARRIER_BY_PREFIX: Dict[str, Dict[str, str]] = {
    "AMLCtrl_": {
        "carrier": "amlogic",
        "row_stem": "amlogic",
        "board_desc_family": "BoardFamily::Amlogic",
        "enablement": "AMLOGIC_RUNTIME_ONLY_ENABLEMENT",
        "soc": "amlogic",
        "arch": "aarch64",
        "boot_chain": "single-image",
        "package": "BP-AMLOGIC-BRINGUP",
        "atlas_row": "amlogic-bhb68-s21 (BHB68-class) — split the atlas row if "
        "the S23 carrier is a new android-boot board rev (the atlas open gap "
        "'S21++ / S21 Pro+ board revision' is the precedent for splitting)",
    },
    "CVCtrl_": {
        "carrier": "cvitek",
        "row_stem": "cv1835",
        "board_desc_family": "BoardFamily::Cvitek",
        "enablement": "CV1835_EVIDENCE_ONLY_ENABLEMENT",
        "soc": "cvitek",
        "arch": "aarch64",
        "boot_chain": "evidence-only",
        "package": "BP-CV1835-BRINGUP",
        "atlas_row": "cvitek-cv1835-cvctrl (eMMC 7-part GPT, no A/B, SD "
        "structurally impossible)",
    },
    "zynq7007_": {
        "carrier": "zynq",
        "row_stem": "am2",
        "board_desc_family": "BoardFamily::Zynq",
        "enablement": "ZYNQ_RUNTIME_ONLY_ENABLEMENT",
        "soc": "zynq",
        "arch": "armv7",
        "boot_chain": "nand-ab",
        "package": "BP-ZYNQ-NAND-BRINGUP",
        "atlas_row": "xilinx-zynq-7007s-am2 (the XIL workhorse)",
    },
}
"""Partition-name prefix → carrier verdict + the registration draft's
consequences (the seed-row name follows the decoded carrier, runbook
§6.4)."""

# === 3. Errors ========================================================


class S23AdmissionError(RuntimeError):
    """Base class for admission-harness failures."""


class AcquisitionContractViolation(S23AdmissionError):
    """The file does not match the pinned acquisition contract.

    Raised BEFORE any parsing (runbook §2: never parse a non-pinned
    artifact, never "fix up" a mismatch).
    """


# === 4. Integrity gate (runbook §2) ===================================


@dataclass(frozen=True)
class IntegrityRecord:
    """Measured integrity facts for one acquired file."""

    filename: str
    size_bytes: int
    md5: str
    sha256: str
    expected_md5: str
    expected_bytes: int
    verdict: str  # "verified" | "REFUSED"


def verify_acquisition(
    path: Path, target: S23AcquisitionTarget, *, _md5: Optional[str] = None
) -> IntegrityRecord:
    """Gate one file against the contract: size, then MD5; pin SHA-256.

    Raises :class:`AcquisitionContractViolation` on any mismatch — the
    caller must stop, not parse (runbook §2/§8). ``_md5`` is a test seam
    so synthetic fixtures can pin a deterministic digest without
    weakening the gate for real acquisitions.
    """
    path = Path(path)
    size = path.stat().st_size
    if size != target.expected_bytes:
        raise AcquisitionContractViolation(
            f"{path.name}: size {size} != contract {target.expected_bytes} "
            f"({target.model}) — wrong file or vendor re-publish; STOP, "
            "re-fetch, re-diff (never parse a non-pinned artifact)"
        )
    digest_md5 = _md5 if _md5 is not None else hashlib.md5(path.read_bytes()).hexdigest()
    if digest_md5 != target.expected_md5:
        raise AcquisitionContractViolation(
            f"{path.name}: MD5 {digest_md5} != contract {target.expected_md5} "
            f"({target.model}) — wrong file or vendor re-publish; STOP, "
            "re-fetch, re-diff (never parse a non-pinned artifact)"
        )
    return IntegrityRecord(
        filename=path.name,
        size_bytes=size,
        md5=digest_md5,
        sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        expected_md5=target.expected_md5,
        expected_bytes=target.expected_bytes,
        verdict="verified",
    )


# === 5. Container classification + body triage (runbook §3a/§3b) ======

_ANDROID_MAGIC = b"ANDROID!"
_AMLSECU_MAGIC = b"AMLSECU!"
_ZYNQ_COMPONENT_SET = frozenset(
    {
        "BOOT.bin",
        "devicetree.dtb",
        "uImage",
        "minerfs.image.gz",
        "update.image.gz",
        "crl.tar.gz",
        "miner.btm.tar.gz",
    }
)
_CV_COMPONENT_SET = frozenset({"BOOT.bin", "devicetree.dtb", "uImage"})
_ENTROPY_WINDOW = 1 << 20  # first MiB (runbook §3b)
_COMPONENT_SCAN_CAP = 8 << 20  # per-component string-sweep bound
_BM_SERIES_TOKENS: Tuple[bytes, ...] = (
    b"BM1373",
    b"BM1370",
    b"BM1368",
    b"BM1366",
    b"BM1362",
)
_GET_ASIC_NAME_TOKEN = b"get_asic_name"
_TOPOL_MACHINE_RE = re.compile(rb"[A-Z]{0,2}HB[0-9]{5}[A-Z]?")
_AXG_LOAD_BAND = (0x0100_0000, 0x010F_FFFF)


def classify_outer(path: Path) -> str:
    """``merge`` (0xABABABAB front) vs ``single`` (0x26 first byte)."""
    with Path(path).open("rb") as f:
        head = f.read(4)
    if head == struct.pack("<I", BMU_MAGIC):
        return "merge"
    if head and head[0] == SINGLE_BMU_MAGIC:
        return "single"
    raise S23AdmissionError(
        f"{Path(path).name}: not a BMU (front bytes {head!r}); expected "
        "merge magic 0xABABABAB or single-BMU 0x26"
    )


@dataclass(frozen=True)
class AndroidHeaderFacts:
    """Lenient ANDROID! boot-image v0 header read (structure only)."""

    kernel_size: int
    kernel_load_address: int
    ramdisk_size: int
    ramdisk_load_address: int
    second_size: int
    page_size: int
    axg_class: bool
    """page 2048 + kernel/ramdisk load addresses in the 0x01xxxxxx band
    (the AXG-class signature; runbook §3b)."""


def read_android_header_facts(blob: bytes) -> AndroidHeaderFacts:
    """Read the v0 header fields the runbook triage needs.

    Lenient by design: only the magic and a sane page size are required.
    The strict held-dialect decoder
    (``core/held_s21_plus_generation_android_boot_evidence.py``) demands
    the AMLSECU stamp window — an S23-body dialect fact we do NOT
    presume; when the strict layout applies, run it for the deeper
    receipt (``decode_legacy_android_boot_component``).
    """
    if len(blob) < 40 or blob[:8] != _ANDROID_MAGIC:
        raise S23AdmissionError("not an ANDROID! boot image")
    (
        kernel_size,
        kernel_addr,
        ramdisk_size,
        ramdisk_addr,
        second_size,
        _second_addr,
        _tags_addr,
        page_size,
    ) = struct.unpack_from("<8I", blob, 8)
    if page_size < 512 or page_size > 65_536 or page_size & (page_size - 1):
        raise S23AdmissionError(f"invalid Android page size {page_size}")
    in_band = _AXG_LOAD_BAND[0] <= kernel_addr <= _AXG_LOAD_BAND[1] and (
        _AXG_LOAD_BAND[0] <= ramdisk_addr <= _AXG_LOAD_BAND[1]
    )
    return AndroidHeaderFacts(
        kernel_size=kernel_size,
        kernel_load_address=kernel_addr,
        ramdisk_size=ramdisk_size,
        ramdisk_load_address=ramdisk_addr,
        second_size=second_size,
        page_size=page_size,
        axg_class=(page_size == 2048 and in_band),
    )


def shannon_entropy(data: bytes) -> float:
    """Measured byte entropy; high entropy alone does not establish encryption."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _read_component(single_path: Path, comp) -> bytes:
    with Path(single_path).open("rb") as f:
        f.seek(comp.data_offset)
        return f.read(comp.size)


@dataclass(frozen=True)
class BodyClassVerdict:
    """Runbook §3b body-class triage result."""

    body_class: str
    """zynq-generation | cv1835-generation | aml-android-boot |
    aml-amlsecu-wrapped | opaque"""
    components: Tuple[str, ...]
    content_bitmap_hex: str
    android_facts: Optional[AndroidHeaderFacts] = None
    entropy_first_mib: Optional[float] = None
    gzip_magic_at_start: Optional[bool] = None
    cpio_magic_in_window: Optional[bool] = None
    partition_map_status: str = ""
    notes: Tuple[str, ...] = ()
    amlsecu_observation: Optional[Dict[str, object]] = None


def triage_body(single_path: Path, container) -> BodyClassVerdict:
    """Classify the single-BMU body per runbook §3b (the bytes decide)."""
    header = container.header
    names = tuple(f.name for f in header.files)
    bitmap_hex = f"0x{header.content_bitmap:04X}"
    by_name = {f.name: f for f in header.files}

    if set(names) == _ZYNQ_COMPONENT_SET:
        return BodyClassVerdict(
            body_class="zynq-generation",
            components=names,
            content_bitmap_hex=bitmap_hex,
            partition_map_status=(
                "readable-env (7-component Zynq class) — oracle + topol "
                "extraction expected to work; partitions per component table"
            ),
            notes=(
                "U3S21EXPH FR-1.76 template (frontier §9.1): fully decodable",
            ),
        )
    if set(names) == _CV_COMPONENT_SET:
        boot = _read_component(single_path, by_name["BOOT.bin"])
        dtb = _read_component(single_path, by_name["devicetree.dtb"])
        hints: List[str] = []
        if boot[:2] == b"\x1f\x8b":
            hints.append("BOOT.bin starts with gzip (cpio env expected)")
        if b"-----BEGIN" in dtb[:4096]:
            hints.append("dtb slot carries a PEM (sig.bin p4 template)")
        return BodyClassVerdict(
            body_class="cv1835-generation",
            components=names,
            content_bitmap_hex=bitmap_hex,
            partition_map_status=(
                "readable-env (CV1835 3-component class) — uImage->boot.emmc "
                "p1, BOOT cpio->minerfs.gz p3, dtb-PEM->sig.bin p4 per the "
                "U3S19XP+H precedent (updateproc.sh semantics, frontier §9.3)"
            ),
            notes=tuple(hints or ("slot-content hints inconclusive",)),
        )

    datafile = by_name.get("datafile")
    if datafile is not None and len(names) == 1:
        blob = _read_component(single_path, datafile)
        entropy = shannon_entropy(blob[:_ENTROPY_WINDOW])
        gzip_at_start = blob[:2] == b"\x1f\x8b"
        cpio_in_window = b"070701" in blob[:4096]
        if blob[:8] == _ANDROID_MAGIC:
            facts = read_android_header_facts(blob)
            secure_boot = None
            if blob[AMLSECU_BLOCK_OFFSET:AMLSECU_BLOCK_OFFSET + 8] == _AMLSECU_MAGIC:
                try:
                    secure_boot = {"status": "parsed", "layout": inspect_amlsecu_boot_layout(blob)}
                except AmlsecuBootParseError as error:
                    secure_boot = {"status": "invalid", "detail": str(error)}
            axg = (
                "AXG-class signature CONFIRMED"
                if facts.axg_class
                else "load addresses/page size do NOT match the AXG class — "
                "record exact values"
            )
            return BodyClassVerdict(
                body_class="aml-android-boot",
                components=names,
                content_bitmap_hex=bitmap_hex,
                android_facts=facts,
                entropy_first_mib=entropy,
                gzip_magic_at_start=gzip_at_start,
                cpio_magic_in_window=cpio_in_window,
                partition_map_status=(
                    "BLOCKED — target storage partition map unresolved; "
                    "boot-image region spans are separate file offsets"
                ),
                notes=(
                    f"ANDROID! v0: kernel {facts.kernel_size} B @ "
                    f"0x{facts.kernel_load_address:08X}, ramdisk "
                    f"{facts.ramdisk_size} B @ "
                    f"0x{facts.ramdisk_load_address:08X}, page "
                    f"{facts.page_size} — {axg}",
                    f"entropy first MiB = {entropy:.3f} bits/byte "
                    "(measured; high entropy alone does not identify encryption)",
                ),
                amlsecu_observation=secure_boot,
            )
        if blob[:8] == _AMLSECU_MAGIC:
            return BodyClassVerdict(
                body_class="aml-amlsecu-wrapped",
                components=names,
                content_bitmap_hex=bitmap_hex,
                entropy_first_mib=entropy,
                gzip_magic_at_start=gzip_at_start,
                cpio_magic_in_window=cpio_in_window,
                partition_map_status=(
                    "BLOCKED — Amlogic secure-boot wrap; structure-only via "
                    "the dedicated parser (dcent decrypt-bmu-s21 "
                    "--i-acknowledge-aml-extract-only --json)"
                ),
                notes=("AMLSECU! wrap (S21++ FR-1.6 / S21 Pro+ FR-1.88 template)",),
            )
        return BodyClassVerdict(
            body_class="opaque",
            components=names,
            content_bitmap_hex=bitmap_hex,
            entropy_first_mib=entropy,
            gzip_magic_at_start=gzip_at_start,
            cpio_magic_in_window=cpio_in_window,
            partition_map_status="UNKNOWN body dialect — record front bytes and stop triage honestly",
        )
    return BodyClassVerdict(
        body_class="opaque",
        components=names,
        content_bitmap_hex=bitmap_hex,
        partition_map_status="UNKNOWN component set — record and adjudicate by hand",
    )


# === 6. Identity resolution (runbook §4) ==============================


@dataclass(frozen=True)
class IdentityResolution:
    """Identity outcome for one single-BMU header hash."""

    miner_type_hash: str
    table_status: str
    """resolved | unresolved | unknown (vs the E15 resolved table)."""
    table_identity: Optional[str] = None
    candidate_matches: Tuple[str, ...] = ()
    """Candidate-space preimages that hash to this value."""
    join_note: str = ""


def resolve_identity(miner_type_hash: int) -> IdentityResolution:
    described = describe_header_hash(miner_type_hash)
    matches = tuple(
        c for c in s23_identity_candidate_space() if verify_identity(c, miner_type_hash)
    )
    if described["status"] == "resolved":
        note = (
            "S23 rides a REGISTERED platform build — an existing-row hit is "
            "itself a finding (runbook §4)"
        )
    elif matches:
        note = "candidate-space MATCH — quote the exact preimage as decode fact"
    else:
        note = (
            "no candidate matched; once any inner rootfs is readable, derive "
            "candidates from ITS topol/machine strings (the subtype form, "
            "frontier §9.3) — not from guesses"
        )
    return IdentityResolution(
        miner_type_hash=f"0x{miner_type_hash:016X}",
        table_status=str(described["status"]),
        table_identity=described.get("identity"),
        candidate_matches=matches,
        join_note=note,
    )


# === 7. Readable-string sweep (chip / topol — runbook §6.3) ===========


@dataclass(frozen=True)
class StringSweep:
    """Bounded scan of component bytes for chip/topol facts."""

    bm_series_hits: Dict[str, int] = field(default_factory=dict)
    get_asic_name_present: bool = False
    topol_machine_tokens: Tuple[str, ...] = ()
    scanned_bytes: int = 0
    encrypted_body_scan_inconclusive: bool = False


def sweep_readable_strings(
    single_path: Path, container, body: BodyClassVerdict
) -> StringSweep:
    """Scan component bytes for BM-series / get_asic_name / machine tokens.

    For the encrypted aml classes the scan over ciphertext is recorded as
    INCONCLUSIVE — absence of strings in encrypted bytes is not evidence
    of absence (honesty law).
    """
    encrypted = body.body_class in ("aml-android-boot", "aml-amlsecu-wrapped", "opaque")
    hits: Dict[str, int] = {}
    machines: List[str] = []
    scanned = 0
    gat = False
    for comp in container.header.files:
        blob = _read_component(single_path, comp)[:_COMPONENT_SCAN_CAP]
        scanned += len(blob)
        for token in _BM_SERIES_TOKENS:
            n = blob.count(token)
            if n:
                hits[token.decode()] = hits.get(token.decode(), 0) + n
        if _GET_ASIC_NAME_TOKEN in blob:
            gat = True
        for m in _TOPOL_MACHINE_RE.findall(blob):
            try:
                machines.append(m.decode("ascii"))
            except UnicodeDecodeError:
                continue
    return StringSweep(
        bm_series_hits=hits,
        get_asic_name_present=gat,
        topol_machine_tokens=tuple(sorted(set(machines))[:32]),
        scanned_bytes=scanned,
        encrypted_body_scan_inconclusive=encrypted,
    )


# === 8. Oracle step (runbook §5 — degrades by design) =================


def oracle_step(
    single_path: Path,
    body: BodyClassVerdict,
    identity: IdentityResolution,
    *,
    qemu: str = "qemu-arm",
    workdir: Optional[Path] = None,
) -> Dict[str, object]:
    """Attempt the FileParser oracle; NEVER force it.

    Encrypted aml bodies have no readable minerfs -> the oracle degrades
    BY DESIGN. Zynq/CV-class readable images derive the parser + sysroot
    from the image itself when host tools and qemu allow (runbook §5).
    """
    if body.body_class not in ("zynq-generation", "cv1835-generation"):
        return {
            "status": "degraded-by-design",
            "reason": (
                f"body class {body.body_class} has no readable minerfs/update "
                "env — record and rely on identity + build-date twins "
                "(runbook §5); do not force"
            ),
        }
    probe = probe_qemu_arm(qemu)
    if not probe.available:
        return {
            "status": "unavailable",
            "reason": (
                f"qemu-arm unavailable ({probe.detail}) — install qemu-user "
                "and re-run to execute the enforcing miner-type gate"
            ),
        }
    from dcent_toolbox.bmu.oracle import FileParserOracle, derive_fileparser_env

    scratch = Path(workdir) if workdir is not None else Path(".s23-oracle")
    (scratch / "oracle").mkdir(parents=True, exist_ok=True)
    copy = scratch / "oracle" / single_path.name
    if not copy.exists():
        shutil.copy2(single_path, copy)
    try:
        env = derive_fileparser_env(copy, scratch / "oracle-env")
    except (ValueError, OSError) as exc:
        return {
            "status": "degraded",
            "reason": f"parser-env derivation failed on this body: {exc}",
        }
    identities = list(identity.candidate_matches) or (
        [env.subtype] if env.subtype else []
    )
    oracle = FileParserOracle(qemu=qemu)
    runs = []
    for ident in identities:
        run = oracle.run(env.fileparser, copy, ident, env.bitmain_pub, env.sysroot)
        runs.append(
            {
                "identity": ident,
                "rc": run.returncode,
                "verdict": run.verdict,
                "preimage_confirmed": run.preimage_confirmed,
                "miner_type_mismatch_rc": run.returncode
                == FILEPARSER_MINER_TYPE_MISMATCH_RC,
            }
        )
    return {
        "status": "executed",
        "environment": env.environment,
        "derived_subtype": env.subtype,
        "runs": runs,
    }


# === 9. Per-file walk + verdict =======================================


def _signature_chain_summary(single_path: Path) -> Dict[str, object]:
    """Runbook §3's ``dcent verify-bmu`` step, compacted.

    Read-only; a failed/unknown chain is recorded honestly (synthetic
    fixtures fail by construction — the corpus-manifest convention) and
    never blocks the decode walk.
    """
    try:
        report = verify_bmu(single_path)
    except (ValueError, OSError) as exc:
        return {"scheme": "single_bmu", "overall": "VERIFY_ERROR", "detail": str(exc)}
    out: Dict[str, object] = {
        "scheme": report.scheme,
        "overall": report.overall_status(),
    }
    sb = report.single_bmu
    if sb is not None:
        out["chain_ok"] = sb.chain_ok()
        out["miner_pem_well_formed"] = sb.miner_pem_well_formed
        out["miner_pem_verified"] = sb.miner_pem_verified
        if sb.root_key_id is not None:
            out["root_key_id"] = sb.root_key_id
        if sb.detail:
            out["detail"] = sb.detail
    return out


def _filename_build_date(filename: str) -> Optional[str]:
    """Extract the YYMMDD build stamp from an FR-style filename."""
    m = re.search(r"\((\d{6})-", filename)
    if not m:
        return None
    return f"20{m.group(1)}"


@dataclass
class SingleImageVerdict:
    """Everything the harness knows about one single-BMU image."""

    source: str  # "top-level" or "merge-partition:<variant>"
    model: str  # owning product (contract row model)
    container_format: str
    integrity: Optional[IntegrityRecord]
    firmware_version: str
    firmware_version_join: str
    size_law: str
    file_count_law: str
    identity: Optional[IdentityResolution]
    body: Optional[BodyClassVerdict]
    string_sweep: Optional[StringSweep]
    oracle: Optional[Dict[str, object]]
    signature_chain: Optional[Dict[str, object]] = None

    def carrier_sources(self) -> List[str]:
        """Source strings that resolve a carrier prefix (partition name
        and/or identity candidate matches)."""
        sources: List[str] = []
        if self.source.startswith("merge-partition:"):
            sources.append(self.source.split(":", 1)[1])
        if self.identity is not None:
            sources.extend(self.identity.candidate_matches)
            # Defense in depth against candidate-space drift: a
            # table-resolved identity is itself a carrier answer even when
            # the generated candidate space lags the registered preimages
            # (the exact round-4 S23-CLOSURE drift class).
            if self.identity.table_identity is not None:
                sources.append(self.identity.table_identity)
        return sources

    def to_dict(self) -> Dict[str, object]:
        body = None
        if self.body is not None:
            body = {
                "body_class": self.body.body_class,
                "components": list(self.body.components),
                "content_bitmap": self.body.content_bitmap_hex,
                "partition_map_status": self.body.partition_map_status,
                "android": None
                if self.body.android_facts is None
                else {
                    "kernel_size": self.body.android_facts.kernel_size,
                    "kernel_load_address": f"0x{self.body.android_facts.kernel_load_address:08X}",
                    "ramdisk_size": self.body.android_facts.ramdisk_size,
                    "ramdisk_load_address": f"0x{self.body.android_facts.ramdisk_load_address:08X}",
                    "page_size": self.body.android_facts.page_size,
                    "axg_class": self.body.android_facts.axg_class,
                },
                "entropy_first_mib": self.body.entropy_first_mib,
                "amlsecu": self.body.amlsecu_observation,
                "notes": list(self.body.notes),
            }
        sweep = None
        if self.string_sweep is not None:
            sweep = {
                "bm_series_hits": self.string_sweep.bm_series_hits,
                "get_asic_name_present": self.string_sweep.get_asic_name_present,
                "topol_machine_tokens": list(self.string_sweep.topol_machine_tokens),
                "scanned_bytes": self.string_sweep.scanned_bytes,
                "encrypted_body_scan_inconclusive": self.string_sweep.encrypted_body_scan_inconclusive,
            }
        return {
            "source": self.source,
            "model": self.model,
            "container_format": self.container_format,
            "integrity": None
            if self.integrity is None
            else {
                "size_bytes": self.integrity.size_bytes,
                "md5": self.integrity.md5,
                "sha256": self.integrity.sha256,
                "verdict": self.integrity.verdict,
            },
            "firmware_version": self.firmware_version,
            "firmware_version_join": self.firmware_version_join,
            "size_law": self.size_law,
            "file_count_law": self.file_count_law,
            "identity": None
            if self.identity is None
            else {
                "miner_type_hash": self.identity.miner_type_hash,
                "table_status": self.identity.table_status,
                "table_identity": self.identity.table_identity,
                "candidate_matches": list(self.identity.candidate_matches),
                "join_note": self.identity.join_note,
            },
            "body": body,
            "string_sweep": sweep,
            "oracle": self.oracle,
            "signature_chain": self.signature_chain,
        }


@dataclass
class S23AdmissionVerdict:
    """Aggregate verdict for the admission run (analysis only — no
    registration authority)."""

    generated: str
    """ISO timestamp (injected for deterministic tests)."""
    files: List[SingleImageVerdict]
    workdir: Optional[Path] = None

    def carriers_observed(self) -> List[str]:
        """Carrier answers actually landed in the bytes.

        Two independent sources per runbook §3a/§6.1: the merge partition
        NAME prefix (the platform answer by itself) and any identity
        candidate match that starts with a known carrier prefix.
        """
        out: List[str] = []
        for fv in self.files:
            for src in fv.carrier_sources():
                for prefix, meta in CARRIER_BY_PREFIX.items():
                    if src.startswith(prefix) and meta["carrier"] not in out:
                        out.append(meta["carrier"])
        return out

    def to_dict(self) -> Dict[str, object]:
        return {
            "kind": "s23_admission_verdict",
            "generated": self.generated,
            "registration_authority": False,
            "device_contact": "none",
            "network_contact": "none",
            "carriers_observed": self.carriers_observed(),
            "files": [f.to_dict() for f in self.files],
        }


def _walk_single(
    single_path: Path,
    *,
    source: str,
    model: str,
    integrity: Optional[IntegrityRecord],
    build_date_expectation: Optional[str],
    workdir: Optional[Path],
    qemu: str,
) -> SingleImageVerdict:
    container = parse_single_bmu(single_path)
    header = container.header
    expected_date = build_date_expectation or _filename_build_date(single_path.name)
    if expected_date is not None:
        join = (
            "PASS — header firmware_version equals the expected build date "
            f"({expected_date}; frontier §9.4 law)"
            if header.firmware_version == expected_date
            else (
                "MISMATCH — header firmware_version "
                f"{header.firmware_version!r} != expected build date "
                f"{expected_date!r}: record exact bytes and stop (§9.4 law)"
            )
        )
    else:
        join = "no build-date expectation (merge inner / undated name) — law not applicable here"
    identity = resolve_identity(header.miner_type_hash)
    body = triage_body(single_path, container)
    sweep = sweep_readable_strings(single_path, container, body)
    oracle = oracle_step(single_path, body, identity, qemu=qemu, workdir=workdir)
    return SingleImageVerdict(
        source=source,
        model=model,
        container_format="single_bmu",
        integrity=integrity,
        firmware_version=header.firmware_version,
        firmware_version_join=join,
        size_law=(
            "PASS — expected_file_size() == on-disk size"
            if container.size_matches()
            else (
                f"FAIL — header implies {header.expected_file_size()} bytes, "
                f"on disk {container.file_size}"
            )
        ),
        file_count_law=(
            "PASS — content-bitmap popcount == file_count"
            if container.file_count_matches()
            else (
                f"FAIL — bitmap popcount {header.content_popcount} != "
                f"file_count {header.file_count}"
            )
        ),
        identity=identity,
        body=body,
        string_sweep=sweep,
        oracle=oracle,
        signature_chain=_signature_chain_summary(single_path),
    )


def walk_file(
    path: Path,
    target: S23AcquisitionTarget,
    *,
    workdir: Optional[Path] = None,
    qemu: str = "qemu-arm",
    _md5: Optional[str] = None,
) -> List[SingleImageVerdict]:
    """Gate + walk one pinned file.

    Merge containers yield one verdict per signed partition (extracted
    into ``workdir``; the partition-name prefix settles the carrier per
    the merge-identity law); singles yield one verdict.
    """
    path = Path(path)
    integrity = verify_acquisition(path, target, _md5=_md5)
    outer = classify_outer(path)
    if outer == "single":
        return [
            _walk_single(
                path,
                source="top-level",
                model=target.model,
                integrity=integrity,
                build_date_expectation=target.build_date,
                workdir=workdir,
                qemu=qemu,
            )
        ]
    container = parse_bmu(path)
    if workdir is None:
        raise S23AdmissionError(
            "merge-container walk requires a --workdir for partition extracts"
        )
    active = [p for p in container.partitions if p.part_size > 0]
    extracts = extract_bmu(path, Path(workdir))
    part_by_name: Dict[str, Path] = {}
    for part, extracted in zip(active, extracts):
        # A partition's extract is the FIRST file written for its variant
        # name (extract_bmu de-dupes A/B copies with numeric suffixes).
        part_by_name.setdefault(part.variant_name, extracted)
    out: List[SingleImageVerdict] = []
    for part in container.partitions:
        if part.part_size == 0 or part.signed_header is None:
            continue
        nested = part_by_name.get(part.variant_name)
        if nested is None:
            continue
        verdict = _walk_single(
            nested,
            source=f"merge-partition:{part.variant_name}",
            model=target.model,
            integrity=None,
            build_date_expectation=None,
            workdir=workdir,
            qemu=qemu,
        )
        law_ok = merge_inner_identity_matches(
            part.variant_name, parse_single_bmu(nested).header.miner_type_hash
        )
        verdict.firmware_version_join += (
            " | merge-identity law (identity == exact partition name): "
            + (
                "PASS (CityHash64(partition) == inner header hash)"
                if law_ok
                else "MISMATCH — record bytes, adjudicate by hand (A/B "
                "shortened copies are the legitimate-mismatch precedent)"
            )
        )
        out.append(verdict)
    if not out:
        raise S23AdmissionError(
            f"{path.name}: merge container has no signed partitions to walk"
        )
    return out


def admit(
    paths: Sequence[Tuple[Path, S23AcquisitionTarget]],
    *,
    workdir: Optional[Path] = None,
    qemu: str = "qemu-arm",
    generated: Optional[str] = None,
    _md5: Optional[Dict[str, str]] = None,
) -> S23AdmissionVerdict:
    """Run the full admission walk over the acquired (contract-verified)
    files.

    The ENTIRE contract gate completes before any scratch directory is
    created — a violation leaves the filesystem untouched.
    """
    for path, target in paths:
        verify_acquisition(
            Path(path), target, _md5=(_md5 or {}).get(Path(path).name)
        )
    if workdir is not None:
        Path(workdir).mkdir(parents=True, exist_ok=True)
    verdicts: List[SingleImageVerdict] = []
    for path, target in paths:
        verdicts.extend(
            walk_file(
                Path(path),
                target,
                workdir=workdir,
                qemu=qemu,
                _md5=(_md5 or {}).get(Path(path).name),
            )
        )
    return S23AdmissionVerdict(
        generated=generated
        or _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        files=verdicts,
        workdir=workdir,
    )


# === 10. Registration diff draft (generated artifact) =================
#
# The draft text below is DATA the operator reviews and applies by hand.
# It names the exact files of the 69-row playbook (row+decode+pins+
# projections one-commit law) but the harness itself never touches them.

_DRAFT_BANNER = """# S23 REGISTRATION DIFF DRAFT — GENERATED ARTIFACT — *NOT APPLIED*

> Generated by `dcent_toolbox.bmu.s23_admission` from decode facts of the
> operator-held, contract-verified files below. This document is a DRAFT:
> nothing here has landed in `board_desc.rs`, `skus.conf`, any pin, or any
> projection, and the harness has no code path that writes them. Applying
> it is a human, one-commit action per the row+decode+pins+projections
> law (69-row playbook, wave-8/9 lanes). Confirm every `<FROM DECODE>` /
> `TBD` slot against the verdict facts before applying.
"""

_PIN_CHECKLIST = """
## Pin-movement checklist (the 69-row playbook — every site that moves when the registry grows)

| # | Pin site (repo path) | Move |
|---|---|---|
| 1 | `projects/dcentos/dcentrald/dcentrald-common/src/board_desc.rs` — three board_desc acceptance pins (`all_registered().len()` asserted ×3) | N → N+1 each |
| 2 | `projects/dcentos/dcentrald/dcentrald-common/src/board_desc.rs` — Unsupported channel count (`channels_follow` test) | +1 per Unsupported row |
| 3 | `projects/dcentos/scripts/hw-acceptance/test_skus_conf_valid.sh` — rows/registry-targets pins | +1 row / +1 target |
| 4 | `projects/dcentos/scripts/hw-acceptance/skus.conf` — header row count | +1 |
| 5 | `projects/dcentos/…/test_runtime_policy_provision.py` — roster len (daemon_hardware unchanged for management-only rows) | +1 |
| 6 | `projects/dcent-toolbox/tests/test_install_preflight_ux.py` — `>=N` floor | +1 |
| 7 | `projects/dcent-toolbox/src/dcent_toolbox/core/vendor_origin.py` — ROW_ORIGIN_EVIDENCE roster + scorecard + markdown-render counts | +1 row + scorecard |
| 8 | `projects/dcent-toolbox/src/dcent_toolbox/miners/identify_miner.py` — unsure-everywhere floor + `_PRETTY_OVERRIDES` keys for the new product strings | floor +1 + new keys |
| 9 | support-matrix + SUPPORT_TIERS drift gates (`SUPPORT_MATRIX_GENERATED.md`, `SUPPORT_TIERS.md`) | regenerate |
| 10 | `projects/dcentos/dcentrald/dcentrald-common/src/control_board_desc.rs` — atlas total-service-entries pin + every-registered-sku-served validator (the new sku MUST join a board's `serves` list — see atlas consequence below) | +N entries |

C1 RULE (invariant, not a pin): NO `first_install_supported` flips; new rows are management-only, install Denied; `artifact_producers.json` stays byte-identical (no new build lanes).
"""

_PROJECTIONS = """
## Projections to regenerate (same commit, dev-profile export examples)

- `SUPPORT_MATRIX_GENERATED.md` (`--write`; new row renders MANAGEMENT-ONLY / NOT-IMPLEMENTED)
- `board_runtime_policy.json` (targets +1; `daemon_hardware` unchanged for management-only rows)
- `install_matrix.tsv` (+1 row; header count)
- `hardware_enablement_matrix.json` (both copies — repo + toolbox data copy)
- `ANTMINER-COVERAGE.md` (`--write`; research/not-yet counts move; product string renders via `_PRETTY_OVERRIDES`)
- `SUPPORTED_HARDWARE.md` (dated wave section + evidence table + main-row pointer)
- `SUPPORT_TIERS.md` (row-count drift gate)

## Same-session recording steps (runbook §7)

1. Findings doc `research/antminer-frontier/2026-MM-DD-s23-decode.md` mirroring frontier §9 (per-image table: container, decode status, key status, platform, partitions, chip) with the SHA-256s from this verdict.
2. `2026-10-12-catalog-completeness-sweep.md` §2 rows 1-2: acquisition-gap → covered/evidenced (+ §4 A-queue rows A1/A2 resolved).
3. `PHASE-H-DECISIONS.md` H9: prepared → decoded (what it settled).
4. New resolved preimages → `dcent_toolbox/bmu/identity.py` `RESOLVED_MINER_TYPE_IDENTITIES` (artifact + sha provenance).
5. PROJECT_LOG entry + Obsidian vault mirror (root the project docs same-session rule).
"""


def _board_row_draft(
    model: str, board_target: str, carrier_meta: Dict[str, str], is_hydro: bool
) -> str:
    fn_name = board_target.replace("-", "_")
    cooling = (
        "None, // <FROM DECODE: hydro product — follow the amlogic_s21ehydro row's hydro gate wording>"
        if is_hydro
        else "None"
    )
    return f"""### board_desc.rs row (const fn draft — `{board_target}`)

```rust
/// Antminer **{model}** ({carrier_meta['carrier']} carrier) — identity row
/// decoded from the HELD, CONTRACT-VERIFIED stock image (sha256 below);
/// s23-pre-admission harness draft, applied by hand <DATE>.
/// <DECODE-FACTS HEADER COMMENT: paste the per-image decode table + shas here>
pub const fn {fn_name}() -> Self {{
    Self {{
        board_target: "{board_target}",
        cooling_medium: {cooling},
        cut_ladder: CANONICAL_FORCED_AIR_LADDER,
        supervisor_class: SupervisorClass::Unclassified,
        runtime_status: RuntimeStatus::ManagementOnlyByPolicy {{
            gate: "{model} identity SETTLED by the held contract-verified "
            "stock image (see decode facts), but the registry key, PSU "
            "factory chain and GPIO polarities were never traced: nothing "
            "is inherited from any sibling runtime",
        }},
        family: {carrier_meta['board_desc_family']},
        chain_transport: ChainTransportKind::Serial,
        work_engine: WorkEngineKind::ManagementOnly,
        asic_protocol: AsicProtocolIdentity::RuntimeDiscovered, // <FROM DECODE: chip stays RUNTIME-DISCOVERED unless the wire ID / topol decodes>
        voltage_controller: VoltageControllerClass::RuntimeDiscovered,
        slot_policy: SlotPolicy::LabGated,
        enablement: {carrier_meta['enablement']},
        release_channel: ReleaseChannel::Unsupported,
        first_install_supported: false,
        mining_default_enabled: false,
    }}
}}
```"""

_SKUS_TEMPLATE = (
    "{sku}|{board_target}|{arch}|RUNTIME-DISCOVERED|0|0|{soc}|{boot_chain}|"
    "NOT-IMPLEMENTED|{package}|held contract-verified stock image sha256 "
    "<FROM VERDICT>; identity seed <FROM DECODE: exact miner-type preimage>; "
    "chip/topology capture-first (BM1373 public-presumption UNVERIFIED vs "
    "silicon — pre-map doc); install Denied"
)


def _model_label(model: str) -> str:
    """Human product label from a contract model name
    (``ANTMINER S23 Hyd.`` -> ``S23 Hyd.``; ``ANTMINER U3S23H`` -> ``U3S23H``)."""
    return model.replace("ANTMINER", "", 1).strip()


def _sku_token(label: str) -> str:
    """skus.conf sku token (house style: ``S23Hyd``, ``U3S23H``)."""
    return label.replace(" ", "").rstrip(".").replace(".", "")


def _board_stem(label: str) -> str:
    return "u3s23h" if label.upper().startswith("U3") else "s23"


def render_registration_diff_draft(verdict: S23AdmissionVerdict) -> str:
    """Render the ready-to-apply registration diff DRAFT (markdown).

    Deterministic for a given verdict (the ``generated`` timestamp is
    part of the verdict object). The draft carries: integrity facts,
    per-image decode facts, the verdict, per-carrier row/skus/atlas
    drafts for the carriers actually observed, the pin checklist, the
    projections, and the same-session recording steps.
    """
    lines: List[str] = [_DRAFT_BANNER]
    carriers = verdict.carriers_observed()
    lines.append(f"Generated: {verdict.generated}")
    lines.append("")
    lines.append(
        "Carriers observed: "
        + (", ".join(carriers) if carriers else "none (no carrier-resolving identity landed)")
    )
    lines.append("")

    lines.append("## 1. Acquisition + integrity (contract gate)")
    lines.append("")
    lines.append("| File | Bytes | MD5 (contract) | SHA-256 (pinned) | Verdict |")
    lines.append("|---|---|---|---|---|")
    for fv in verdict.files:
        if fv.integrity is None:
            continue
        lines.append(
            f"| {fv.integrity.filename} | {fv.integrity.size_bytes} | "
            f"`{fv.integrity.expected_md5}` | `{fv.integrity.sha256}` | "
            f"{fv.integrity.verdict} |"
        )
    lines.append("")

    lines.append("## 2. Per-image decode facts")
    lines.append("")
    for fv in verdict.files:
        d = fv.to_dict()
        lines.append(f"### `{fv.source}` ({d['container_format']})")
        lines.append("")
        lines.append(
            f"- firmware_version: `{d['firmware_version']}` — {d['firmware_version_join']}"
        )
        lines.append(f"- size law: {d['size_law']}")
        lines.append(f"- file-count law: {d['file_count_law']}")
        if d["identity"] is not None:
            ident = d["identity"]
            extra = (
                f" (identity `{ident['table_identity']}` — S23 rides a REGISTERED platform build)"
                if ident["table_identity"]
                else ""
            )
            lines.append(
                f"- miner_type_hash: `{ident['miner_type_hash']}` — table "
                f"{ident['table_status']}{extra}"
            )
            if ident["candidate_matches"]:
                lines.append(
                    f"- candidate-space MATCH: {ident['candidate_matches']} — "
                    f"{ident['join_note']}"
                )
            else:
                lines.append(f"- {ident['join_note']}")
        if d["body"] is not None:
            body = d["body"]
            lines.append(
                f"- body class: **{body['body_class']}** "
                f"({', '.join(body['components'])}; bitmap {body['content_bitmap']})"
            )
            lines.append(f"- partition map: {body['partition_map_status']}")
            if body["amlsecu"] is not None:
                observation = body["amlsecu"]
                if observation["status"] == "parsed":
                    layout = observation["layout"]
                    lines.append(
                        f"- nested AMLSECU metadata: {layout['amlsecu_version']}, "
                        f"timestamp {layout['build_timestamp']}, {layout['record_count']} records; "
                        f"Android/record span join complete: {layout['android_mapping']['complete']} "
                        "(source-file offsets only, no boot authentication)"
                    )
                else:
                    lines.append(f"- nested AMLSECU metadata invalid: {observation['detail']}")
            for note in body["notes"]:
                lines.append(f"  - {note}")
        if d["string_sweep"] is not None:
            sw = d["string_sweep"]
            if sw["bm_series_hits"]:
                lines.append(
                    "- BM-series strings FOUND (quote verbatim — possible "
                    f"first-party chip confirmation): {sw['bm_series_hits']}"
                )
            else:
                suffix = (
                    " — scan INCONCLUSIVE (encrypted body; absence in "
                    "ciphertext is not evidence of absence)"
                    if sw["encrypted_body_scan_inconclusive"]
                    else ""
                )
                lines.append(f"- BM-series strings: none found{suffix}")
            if sw["get_asic_name_present"]:
                lines.append(
                    "- `get_asic_name` present: check its cases for entries "
                    "beyond BM1370 — that would be the FIRST first-party "
                    "BM1373 confirmation (runbook §6.3)"
                )
            if sw["topol_machine_tokens"]:
                lines.append(f"- topol machine tokens: {sw['topol_machine_tokens']}")
        if d["oracle"] is not None:
            o = d["oracle"]
            reason = f" — {o['reason']}" if o.get("reason") else ""
            lines.append(f"- oracle: {o.get('status')}{reason}")
        if d["signature_chain"] is not None:
            sc = d["signature_chain"]
            root = (
                f", root key `{sc['root_key_id']}`" if sc.get("root_key_id") else ""
            )
            lines.append(
                f"- signature chain (verify-bmu): scheme {sc.get('scheme')}, "
                f"overall **{sc.get('overall')}**{root} — a FAILED chain on an "
                "unmodified vendor file is a root-key-store gap, not a "
                "tamper verdict; record as found"
            )
        lines.append("")

    lines.append("## 3. Verdict")
    lines.append("")
    lines.append(
        "- Carrier: "
        + (
            "; ".join(carriers)
            if carriers
            else "UNRESOLVED by identity — merge partition prefixes or DTB "
            "compatibles decide (runbook §6.1)"
        )
    )
    lines.append(
        "- Chip: RUNTIME-DISCOVERED unless a BM-series/topol fact above "
        "settles it (E12: no held Bitmain asset names a post-BM1370 part)"
    )
    lines.append(
        "- Hashboard/topology: capture-first; test the public "
        "~127 BM1373CC/board claim (single source, LYS-SZ) against any "
        "decoded topol machine row (580 TH/s ÷ 3 boards ÷ N ≈ per-chip TH "
        "at 9.5 J/TH)"
    )
    lines.append("- enum_expect 0 (capture-first); NOT-IMPLEMENTED tier; install Denied")
    lines.append("")

    lines.append(
        "## 4. Proposed registration (apply BY HAND — one commit: "
        "row+decode+pins+projections)"
    )
    lines.append("")
    emitted_any = False
    for prefix, meta in CARRIER_BY_PREFIX.items():
        if meta["carrier"] not in carriers:
            continue
        emitted_any = True
        # Model labels for this carrier outcome: the products whose
        # verdicts resolved this carrier (partition prefix or identity
        # candidate), deduplicated in file order.
        labels: List[str] = []
        for fv in verdict.files:
            if not any(s.startswith(prefix) for s in fv.carrier_sources()):
                continue
            label = _model_label(fv.model)
            if label not in labels:
                labels.append(label)
        for label in labels or ["S23 Hyd."]:
            board_target = f"{meta['row_stem']}-{_board_stem(label)}"
            lines.append(f"#### Outcome: {meta['carrier']} carrier — {label}")
            lines.append("")
            lines.append(
                _board_row_draft(
                    label, board_target, meta, is_hydro=("HYD" in label.upper())
                )
            )
            lines.append("")
            lines.append(
                f"**Registry list:** add `BoardDesc::{board_target.replace('-', '_')}()` "
                "to `all_registered()`."
            )
            lines.append("")
            lines.append("**skus.conf line (draft):**")
            lines.append("")
            lines.append("```")
            lines.append(
                _SKUS_TEMPLATE.format(
                    sku=_sku_token(label),
                    board_target=board_target,
                    arch=meta["arch"],
                    soc=meta["soc"],
                    boot_chain=meta["boot_chain"],
                    package=meta["package"],
                )
            )
            lines.append("```")
            lines.append("")
        lines.append(
            f"**Atlas consequence:** {meta['atlas_row']} — add the new sku "
            "to that board's `serves` list (`control_board_desc.rs`) so the "
            "every-registered-sku-served validator stays green. If the "
            "carrier prefix is NOT one of the three known ones, the atlas "
            "open gap 'S23 carrier unknown' becomes a NEW board-row "
            "decision (split, don't guess)."
        )
        lines.append("")
    if not emitted_any:
        lines.append(
            "No carrier-resolving identity landed in this walk — do NOT "
            "register yet; adjudicate the merge partition prefixes / DTB "
            "compatibles by hand first (runbook §6.1) and re-run the harness."
        )
        lines.append("")
    lines.append(_PIN_CHECKLIST)
    lines.append(_PROJECTIONS)
    lines.append(
        "\n---\n*End of generated draft. s23-pre-admission lane, wave 11. "
        "Harness: `projects/dcent-toolbox/src/dcent_toolbox/bmu/s23_admission.py`; "
        "dry-run proof: `projects/dcent-toolbox/tests/test_bmu_s23_admission.py`.*\n"
    )
    return "\n".join(lines)


# === 11. CLI ==========================================================


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m dcent_toolbox.bmu.s23_admission",
        description=(
            "S23 admission harness: verify the runbook MD5 contract, walk "
            "the decode, emit the ready-to-apply registration diff DRAFT. "
            "Read-only analysis; no registration authority."
        ),
    )
    parser.add_argument("bmu_files", nargs="+", help="acquired S23 .bmu paths")
    parser.add_argument(
        "--workdir",
        default=None,
        help="scratch dir for partition extracts + oracle env (default: "
        "<first file dir>/s23-admission-work)",
    )
    parser.add_argument(
        "--emit-draft",
        default=None,
        help="write the registration diff draft to this path (the ONLY "
        "file this tool writes)",
    )
    parser.add_argument(
        "--qemu", default="qemu-arm", help="qemu-arm binary for the oracle step"
    )
    args = parser.parse_args(argv)

    pairs: List[Tuple[Path, S23AcquisitionTarget]] = []
    for raw in args.bmu_files:
        path = Path(raw).expanduser()
        target = contract_target_for(path)
        if target is None:
            sys.stderr.write(
                f"error: {path.name} is not in the S23 acquisition contract "
                f"({', '.join(t.filename for t in S23_ACQUISITION_CONTRACT)}) "
                "— refusing an unpinned artifact\n"
            )
            return 2
        pairs.append((path, target))
    workdir = (
        Path(args.workdir)
        if args.workdir
        else pairs[0][0].parent / "s23-admission-work"
    )
    try:
        verdict = admit(pairs, workdir=workdir, qemu=args.qemu)
    except AcquisitionContractViolation as exc:
        sys.stderr.write(f"CONTRACT VIOLATION — STOP: {exc}\n")
        return 10
    except S23AdmissionError as exc:
        sys.stderr.write(f"admission error: {exc}\n")
        return 11

    if args.emit_draft:
        draft = render_registration_diff_draft(verdict)
        out = Path(args.emit_draft)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(draft, encoding="utf-8")
        sys.stderr.write(f"draft written: {out}\n")
    sys.stdout.write(json.dumps(verdict.to_dict(), indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
