# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CV1835 overlay PACKAGE author core — every registered rail, authoring
tier only (compose + offline rehearsal; execution denied by construction).

This is the rail-parameterized generalization of the landed s19kpro author
(``cv1835_s19kpro_overlay_author.py``, which now delegates here and remains
the frozen public contract for that rail): one author core + the per-rail
held-donor descriptor table below. Everything the s19kpro lane proved —
the three-member package, the admission weld, the span law, the offline
rehearsal, the permanent execution refusals — applies per rail unchanged;
only the held donor chain and the same-build model discriminator differ.

The honest rail-by-rail table (every row re-derived from held bytes this
lane, 2026-11-07; a descriptor row below IS the end-to-end verification):

====================== ================================ =====================
rail                   held stock donor (sha-pinned)    verdict
====================== ================================ =====================
cv1835-s19jpro         bitmain-stock-s19jpro-20221226   AUTHORED
                       CVCtrl_BHB42XXX.bin (single BMU,
                       5a8312ec..3d7; byte-identical
                       merge-split copy 00_Antminer_
                       S19j_Pro_CVCtrl_BHB42XXX.bmu)
cv1835-s19kpro         rea-cv-stock-20261030 sd2nand    AUTHORED (landed
                       tar f9e73a4a..3b22d (CIMG         pattern; this
                       payload span; corroborated       module's
                       vnish-farm copy)                  predecessor)
cv1835-s19xp           s19-xp-merge-20241111 01_CVCtrl  AUTHORED
                       single BMU (b13f885f..61e8;
                       registered era 2024-11-07)
cv1835-t21             t21-merge-20240926 01_CVCtrl     AUTHORED
                       single BMU (7a73f10b..32c4)
cv1835-u3s19xpplush    acquisition-20260915 FR-1.4      AUTHORED
                       (251215-U3S19XP+H).bmu single BMU
                       (4418fec8..4eae)
cv1835-s21plus-hydro   acquisition-20261106 merge        AUTHORED
                       release BMU 9a8e5c90..0e1e →
                       CVCtrl_H6HB70701 partition →
                       BOOT.bin (twin-check copy
                       byte-identical; MD5 == S3 ETag)
cv1835-u3s19xph        none exists                      REFUSED — no
                                                         registered
                                                         admission
                                                         reference and no
                                                         donor on any
                                                         official surface
                                                         (the bounded
                                                         negative,
                                                         acquisition-
                                                         20261106 RECEIPT
                                                         §2); FR-catalog
                                                         plain-U3S19XPH
                                                         acquisition or
                                                         bench capture
                                                         are the routes
====================== ================================ =====================

Every span sha above was re-derived this lane from the held bytes and
equals the REGISTERED row in
:data:`dcent_toolbox.core.cv1835_overlay_admission.CV1835_STOCK_P3_REFERENCES`
with the registered first-member length (the s19kpro lane caught a
one-nibble transcription typo in its row; this lane's re-derivation found
the five new rows clean — verified, not assumed). Each held BOOT.bin-class
component is exactly one complete gzip member (tail zero), so the whole
component sha IS the span sha — the same on-p3 span law the sd2nand CIMG
payload satisfies.

The composition (unchanged from the landed lane, the VNish 1.3.6
production shape, our fail-open entry and no setuid — donor-RE §3/§4.3):

* ``runtime/dcent-cv-overlay.tar.gz`` — the staged runtime package
  (:func:`dcent_toolbox.core.cv_overlay_package.build_cv_overlay_package`
  output) that lands at ``/nvdata/dcentos``.
* ``p3-startup/startup-member.gz`` — the appended gzip'd newc member
  (``etc/init.d/S78dcentos``, mode 0755, fail-open body) that rides p3
  BEYOND the SIG-signed first-member span.
* ``manifest.json`` — the typed manifest: ``board_target``, the admission
  reference it welds to, the appended-span geometry, and
  ``install_mode=authoring_denied``.

The SIG-span law every rail rides (donor-RE §3.5, tier honest):
``cvi_verify`` hashes spans whose lengths come from the SIG-partition
image-size record, not the whole 32 MiB window — so an append strictly
beyond the stock first member is verify-transparent BY CONSTRUCTION.
Desk-tier law (disassembly + VNish production corroboration on 13 cells);
bench confirmation remains an admission-tier fact per unit (risk R5).

The promotion gate law (absolute, every artifact below carries it):
DESK-BUILD + OFFLINE-REHEARSAL now; EXECUTION-DENIED until the cv1835
promotion gate flips (dcentos/docs/CV1835_STATUS.md law: board
Unsupported, evidence-only) — and the stock-booted-unit NO case of the
trust-anchor verdict 6822c0fb1 stands regardless. No executor leg exists
in this module on purpose; the honest refusal stubs at the bottom name
the gate and refuse forever-until-flipped.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, NoReturn

from dcent_toolbox.bmu.parser import BmuSingleHeader, parse_bmu
from dcent_toolbox.core.cv1835_overlay_admission import (
    CV1835_STOCK_P3_FIRST_MEMBER_BYTES,
    CV1835_STOCK_P3_REFERENCES,
    MINERFS_SECTORS,
    STOCK_GPT_FIRST_LBAS,
    STOCK_KERNEL_RELEASE,
    admission_probe_for,
    evaluate_cv1835_admission,
)
from dcent_toolbox.core.cv1835_overlay_install import (
    CV1835_INSTALL_TARGETS,
    Cv1835InstallPlanError,
    plan_cv1835_overlay_install,
    rehearse_cv1835_overlay_install,
)
from dcent_toolbox.core.cv_overlay_package import (
    ENTRY_SCRIPT,
    INCUMBENT_SCAN_POLICY,
    MINERFS_STARTUP_ENTRY,
    PERSISTENT_ROUTE,
    STAGE_ROOT,
    build_cv_minerfs_startup_payload,
    build_cv_overlay_package,
)

__all__ = [
    "INSTALL_MODE_AUTHORING_DENIED",
    "PROMOTION_GATE_DENIAL",
    "PACKAGE_MANIFEST_NAME",
    "RUNTIME_PACKAGE_MEMBER",
    "STARTUP_MEMBER_NAME",
    "BOOT_COMPONENT_NAME",
    "HELD_COMPARISON_PACKAGE_REL",
    "HELD_COMPARISON_PACKAGE_SHA256",
    "VNISH_1_3_6_PRODUCTION_SHAPE",
    "Cv1835StockDonorDescriptor",
    "CV1835_STOCK_DONORS",
    "Cv1835AuthorError",
    "HeldInputAbsentError",
    "AuthoringExecutionDeniedError",
    "Cv1835OverlayPackage",
    "held_stock_p3_image",
    "compose_overlay_package",
    "rehearse_overlay_authoring",
    "evaluate_sig_span_transparency",
    "simulated_clean_unit_observations",
    "vnish_production_comparison",
    "stage_package_to_device",
    "apply_startup_member_to_device",
]

INSTALL_MODE_AUTHORING_DENIED = "authoring_denied"
PACKAGE_MANIFEST_NAME = "manifest.json"
RUNTIME_PACKAGE_MEMBER = "runtime/dcent-cv-overlay.tar.gz"
STARTUP_MEMBER_NAME = "p3-startup/startup-member.gz"
BOOT_COMPONENT_NAME = "BOOT.bin"  # single-BMU type-0 component == the p3 image

# The promotion gate denial stamped on every artifact and raised by every
# execution-surface stub. The two citations are the load-bearing law:
# CV1835_STATUS (board Unsupported, evidence-only) + 6822c0fb1 (the
# trust-anchor NO case for stock-booted units).
PROMOTION_GATE_DENIAL = (
    "cv1835 promotion gate: the board is Unsupported/evidence-only "
    "(projects/dcentos/docs/CV1835_STATUS.md) and the stock-booted-unit "
    "trust-anchor NO case (6822c0fb1) stands — DESK-BUILD + "
    "OFFLINE-REHEARSAL only; EXECUTION-DENIED until the gate flips"
)

# The production-CV-overlay comparison target (donor-RE §3.1): what a
# shipping CV overlay package actually carries. Structure verified from
# the held bytes (17 members, every one + .sig).
HELD_COMPARISON_PACKAGE_REL = (
    "research/firmware-archive/rea-cvitek-20261029/"
    "vnish-1.3.6-s21plus-hydro-cv-nand.tar.gz"
)
HELD_COMPARISON_PACKAGE_SHA256 = (
    "539af22e470097a37202ab7f9540afc069241d416ff02b750129990c4ec2dc85"
)
VNISH_1_3_6_PRODUCTION_SHAPE: Mapping[str, Any] = {
    "held_package": HELD_COMPARISON_PACKAGE_REL,
    "sha256": HELD_COMPARISON_PACKAGE_SHA256,
    "members": 17,
    "structure": {
        "runme.sh + runme.sh.sig": (
            "on-device entry: two-level RSA (sign-public.pem.sig checked "
            "against the on-device master key, then every member verified "
            "with openssl dgst -sha256) + md5sum -c fw.md5 under it"
        ),
        "overlay.tar.gz + .sig": (
            "the runtime overlay — a second init tree (121 files) "
            "extracted into the volatile stock root"
        ),
        "scripts/boot + .sig": (
            "static setuid-root trampoline -> bootos.sh (13,064 B, "
            "byte-identical across the whole corpus)"
        ),
        "scripts/bootos.sh + .sig": "the runtime takeover script",
        "scripts/cv_utils + .sig": (
            "the p3 boot-hook writer: scanner + append + no-arg erase"
        ),
        "scripts/updateos.sh + .sig": "the update path (erase + re-append)",
        "sign-public.pem + .sig": "the per-package RSA-2048 verify key",
        "fw.md5 + .sig": "the corruption layer under the signatures",
    },
    "persistence": (
        "p3 append beyond the SIG-signed span (S78HashcoreOS member) + "
        "/nvdata/anthillos staging — production on 13 VNish cells"
    ),
    "evidence": "CVITEK-DONOR-RE §3 (held bytes, sha-verified)",
}

# Donor kinds the held loader knows. A new kind is a new chain of custody
# with its own law text — never an overloaded string.
DONOR_KIND_SD2NAND_TAR_CIMG = "sd2nand-tar-cimg"
DONOR_KIND_SINGLE_BMU = "single-bmu"
DONOR_KIND_MERGE_BMU_CVCTRL = "merge-bmu-cvctrl"


class Cv1835AuthorError(Exception):
    """Refusal from the CV1835 overlay author law (gap always named)."""


class HeldInputAbsentError(Cv1835AuthorError):
    """A required held input is absent — the gap is named, never guessed."""


class AuthoringExecutionDeniedError(Cv1835AuthorError):
    """An execution/device surface was invoked at the authoring tier."""


@dataclass(frozen=True)
class Cv1835StockDonorDescriptor:
    """One rail's held stock-donor chain of custody (all pins verbatim).

    A row in :data:`CV1835_STOCK_DONORS` is the AUTHORING claim that the
    held donor exists, hashes to ``donor_sha256``, and extracts to exactly
    the p3 image whose first member hashes to the REGISTERED admission
    reference — every pin re-derived from held bytes at registration time
    and re-verified by the held-loader tests wherever the corpus is held.
    """

    board_target: str
    compile_time_line2: str
    """The same-build model discriminator (admission gate 5b's registered
    string — from the SAME build as the pinned reference, never a guess)."""

    donor_kind: str
    donor_rel: str
    donor_sha256: str
    container: str  # human chain-of-custody text (manifest-carried)
    era_note: str
    corroborating_rel: str = ""  # byte-identical second copy (provenance)
    tar_member: str = ""  # sd2nand-tar-cimg only
    cvctrl_variant: str = ""  # merge-bmu-cvctrl only


# The per-rail held-donor descriptor table (the CV1835_INSTALL_TARGETS
# convention). Order: the admission module's registration order. Every
# row's span sha + L re-verified against the registered admission rows
# this lane (2026-11-07) from the held bytes named below.
CV1835_STOCK_DONORS: Mapping[str, Cv1835StockDonorDescriptor] = {
    "cv1835-s19jpro": Cv1835StockDonorDescriptor(
        board_target="cv1835-s19jpro",
        compile_time_line2="Antminer BHB42XXX",
        donor_kind=DONOR_KIND_SINGLE_BMU,
        donor_rel=(
            "research/extractions/bitmain-stock-s19jpro-20221226/"
            "unpacked/CVCtrl_BHB42XXX.bin"
        ),
        donor_sha256=(
            "5a8312ec4c55639e6c3a05ad5828079e3b54ee08c55798b12e03b5783bdf34d7"
        ),
        container=(
            "single-BMU v0x26, (count+9)·256+Σsizes size law, BOOT.bin "
            "(type 0) component verbatim at its data_offset — the §1.4 "
            "updateporc.sh rename law dd's this component to p3"
        ),
        era_note=(
            "held stock CV update member 2022-12-26 (the only era held); "
            "double-verified in CV-STOCK-P3-REFERENCES §3 (the inner.bin "
            "first member and the merge-split BOOT.bin carry the same "
            "span sha)"
        ),
        corroborating_rel=(
            "research/extractions/asicminingsupplies/"
            "s19j-pro-merge-20221226/merge-split/"
            "00_Antminer_S19j_Pro_CVCtrl_BHB42XXX.bmu"
        ),
    ),
    "cv1835-s19kpro": Cv1835StockDonorDescriptor(
        board_target="cv1835-s19kpro",
        compile_time_line2="Antminer S19k Pro",
        donor_kind=DONOR_KIND_SD2NAND_TAR_CIMG,
        donor_rel=(
            "research/firmware-archive/rea-cv-stock-20261030/"
            "stock-s19kpro-cv-sd2nand.tar.gz"
        ),
        donor_sha256=(
            "f9e73a4af90af9faacb4ce468cf85de6ea5a580005750a32eb0cc2ea0ac3b22d"
        ),
        container="CIMG-v1, payload at 0x80, target LBA 0xa800",
        era_note=(
            "the platform ground-truth donor (2023-11-15 sd2nand); alt held "
            "era 2024-04-09 merge BOOT.bin 303ed5ed..3d6a (L=8,034,059) — "
            "era flip is a one-line registration change, never a guess"
        ),
        corroborating_rel=(
            "research/firmware-archive/vnish-farm-2026-05-01/stock/"
            "x19/s19kpro/s19k-pro-release-sd2nand-cvctrl-202311151447.tar.gz"
        ),
        tar_member="minerfs.gz",
    ),
    "cv1835-s19xp": Cv1835StockDonorDescriptor(
        board_target="cv1835-s19xp",
        compile_time_line2="Antminer S19 XP",
        donor_kind=DONOR_KIND_SINGLE_BMU,
        donor_rel=(
            "research/extractions/asicminingsupplies/"
            "s19-xp-merge-20241111/merge-split/"
            "01_Antminer_S19_XP_CVCtrl_BHB56XXX.bmu"
        ),
        donor_sha256=(
            "b13f885f9845e8a596927918b6285a032fa3b46bf54de264d21dba5ae7aa61e8"
        ),
        container=(
            "single-BMU v0x26, (count+9)·256+Σsizes size law, BOOT.bin "
            "(type 0) component verbatim at its data_offset — the §1.4 "
            "updateporc.sh rename law dd's this component to p3"
        ),
        era_note=(
            "registered era 2024-11-07 (newest); alt held era 2022-10-31 "
            "sd2nand af8b0965..67be (L=7,892,294) — a pinned sha admits "
            "only that build era (CV-STOCK-P3-REFERENCES §5)"
        ),
    ),
    "cv1835-t21": Cv1835StockDonorDescriptor(
        board_target="cv1835-t21",
        compile_time_line2="Antminer T21",
        donor_kind=DONOR_KIND_SINGLE_BMU,
        donor_rel=(
            "research/extractions/asicminingsupplies/"
            "t21-merge-20240926/merge-split/"
            "01_Antminer_T21_CVCtrl_BHB6870X.bmu"
        ),
        donor_sha256=(
            "7a73f10ba06e972002ee1673b79cab02fb732bf53187c46a6531cbe10f6932c4"
        ),
        container=(
            "single-BMU v0x26, (count+9)·256+Σsizes size law, BOOT.bin "
            "(type 0) component verbatim at its data_offset — the §1.4 "
            "updateporc.sh rename law dd's this component to p3"
        ),
        era_note="held stock CV update member 2024-09-26 (only era held)",
    ),
    "cv1835-u3s19xpplush": Cv1835StockDonorDescriptor(
        board_target="cv1835-u3s19xpplush",
        compile_time_line2="Antminer HHB68XXX",
        donor_kind=DONOR_KIND_SINGLE_BMU,
        donor_rel=(
            "research/firmware-archive/acquisition-20260915/"
            "u3s19xp-plus-h/FR-1.4(251215-U3S19XP+H).bmu"
        ),
        donor_sha256=(
            "4418fec8163c073f083405aac68d4a675c5cd9a26123e1fc479ed3acc3784eae"
        ),
        container=(
            "single-BMU v0x26, (count+9)·256+Σsizes size law, BOOT.bin "
            "(type 0) component verbatim at its data_offset — the §1.4 "
            "updateporc.sh rename law dd's this component to p3"
        ),
        era_note=(
            "FR-1.4(251215-U3S19XP+H), 2025-12-15 (only era held; only "
            "copy held — the donor sha is the whole pin)"
        ),
    ),
    "cv1835-s21plus-hydro": Cv1835StockDonorDescriptor(
        board_target="cv1835-s21plus-hydro",
        compile_time_line2="Antminer H6HB70701",
        donor_kind=DONOR_KIND_MERGE_BMU_CVCTRL,
        donor_rel=(
            "research/firmware-archive/acquisition-20261106/"
            "s21plus-hydro/"
            "Antminer-S21+-Hyd.-merge-release-20250219073020.bmu"
        ),
        donor_sha256=(
            "9a8e5c90639c48ffbfc723f9423d81ba4c24031ee9366de130214977b3fd0e1e"
        ),
        container=(
            "merge BMU → CVCtrl_H6HB70701 partition span (the 0x2601 "
            "preamble IS the inner single-BMU header) → BOOT.bin (type 0) "
            "component verbatim — the §1.4 updateporc.sh rename law dd's "
            "this component to p3"
        ),
        era_note=(
            "the delisted 2025-02-19 merge release still live on Bitmain's "
            "S3 (ACQUIRED 2026-11-06; twin object fetched byte-identical, "
            "MD5 == S3 ETag — acquisition-20261106 RECEIPT); only era held"
        ),
        corroborating_rel=(
            "research/firmware-archive/acquisition-20261106/"
            "s21plus-hydro/twin-check-Antminer-S21+-Hyd.-merge.bmu"
        ),
        cvctrl_variant="CVCtrl_H6HB70701",
    ),
}


@dataclass(frozen=True)
class Cv1835OverlayPackage:
    """A composed rail overlay package + its typed manifest.

    The paired stock image and merged image ride along unlisted (the
    install-plan precedent) so the offline rehearsal recomputes from the
    exact composition bytes without re-reading any input.
    """

    path: Path
    manifest: Mapping[str, Any]
    runtime_manifest: Mapping[str, Any]
    startup_manifest: Mapping[str, Any]
    stock_first_member_sha256: str
    members: tuple[str, ...]
    board_target: str = ""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _walk_first_member_end(image: bytes) -> int:
    """The exact end offset of p3's first gzip member (the SIG-span)."""
    import zlib

    decoder = zlib.decompressobj(31)
    position = 0
    while position < len(image):
        block = image[position : position + 65536]
        decoder.decompress(block)
        position += len(block)
        if decoder.eof:
            return position - len(decoder.unused_data)
    raise Cv1835AuthorError(
        "the stock p3 image has no complete first gzip member — not the "
        "held stock capture shape (gap: the input is not attributable)"
    )


def _donor_for(board_target: str) -> Cv1835StockDonorDescriptor:
    descriptor = CV1835_STOCK_DONORS.get(board_target)
    if descriptor is None:
        known = ", ".join(sorted(CV1835_STOCK_DONORS))
        raise HeldInputAbsentError(
            f"no registered held stock donor for {board_target} (known: "
            f"{known}) — the rail refuses until a donor is acquired AND "
            "the admission reference registered (cv1835_overlay_"
            "admission); never a cross-model stand-in. cv1835-u3s19xph "
            "is the standing example: no stock CV container for it has "
            "ever existed on any official surface (the bounded negative, "
            "acquisition-20261106 RECEIPT §2) — FR-catalog acquisition "
            "of the plain-U3S19XPH sibling or bench capture are the "
            "routes that close it"
        )
    return descriptor


def _verify_weld(
    board_target: str, image: bytes, source_description: str
) -> tuple[str, int]:
    """The common weld: first member sha + L must equal the REGISTERED row."""
    reference = CV1835_STOCK_P3_REFERENCES.get(board_target)
    registered_length = CV1835_STOCK_P3_FIRST_MEMBER_BYTES.get(board_target)
    if reference is None or registered_length is None:
        raise Cv1835AuthorError(
            f"no registered admission reference for {board_target} — the "
            "package cannot weld to an unpinned stock span (the "
            "registration in cv1835_overlay_admission is the only source)"
        )
    try:
        first_end = _walk_first_member_end(image)
    except Cv1835AuthorError as error:
        raise Cv1835AuthorError(
            f"the held donor's {source_description} payload has no "
            f"complete first gzip member: {error}"
        ) from error
    observed_sha = _sha256(image[:first_end])
    if observed_sha != reference or first_end != registered_length:
        raise Cv1835AuthorError(
            f"the held donor payload first member {observed_sha[:16]}…/"
            f"L={first_end} does not match the registered admission "
            f"reference {reference[:16]}…/L={registered_length} "
            "— the corpus and the registration disagree; refuse"
        )
    return reference, first_end


def _read_pinned_donor(repo_root: Path, descriptor: Cv1835StockDonorDescriptor) -> bytes:
    """Read the donor file with its whole-file sha pin enforced."""
    donor = Path(repo_root) / descriptor.donor_rel
    if not donor.is_file():
        raise HeldInputAbsentError(
            f"the held stock donor is absent at {donor} — the "
            f"{descriptor.board_target} stock p3 bytes are a gitignored "
            "corpus input (absent in clean worktrees by design); the gap "
            "closes by running where the corpus is held or by a bench p3 "
            "readback recorded as the reference. No synthetic or "
            "cross-model stand-in is allowed"
        )
    blob = donor.read_bytes()
    observed = _sha256(blob)
    if observed != descriptor.donor_sha256:
        raise Cv1835AuthorError(
            f"the held stock donor sha256 {observed[:16]}… != pin "
            f"{descriptor.donor_sha256[:16]}… — the corpus changed under "
            "the pin; re-pin deliberately or refuse"
        )
    return blob


def _boot_component_from_single_bmu_span(
    board_target: str, span: bytes
) -> bytes:
    """The BOOT.bin (type 0) component from an in-memory single-BMU span.

    Applies the parser's full law on bytes: header magic, the implied
    size formula (``(count+9)·256+Σsizes``), and the content-bitmap
    popcount — the same checks :func:`parse_single_bmu` enforces on
    files, so an in-memory chain of custody is never weaker.
    """
    try:
        header = BmuSingleHeader.from_bytes(span)
    except ValueError as error:
        raise Cv1835AuthorError(
            f"the {board_target} donor's inner single-BMU header failed "
            f"the format contract: {error}"
        ) from error
    if len(span) != header.expected_file_size():
        raise Cv1835AuthorError(
            f"the {board_target} donor's inner single-BMU implied size "
            f"{header.expected_file_size()} != span {len(span)} — the "
            "extraction is not verbatim; refuse"
        )
    if header.content_popcount != header.file_count:
        raise Cv1835AuthorError(
            f"the {board_target} donor's single-BMU content bitmap "
            "popcount != file count — not the held package shape"
        )
    boot = next(
        (f for f in header.files if f.type_id == 0),
        None,
    )
    if boot is None or boot.data_offset + boot.size > len(span):
        raise Cv1835AuthorError(
            f"the {board_target} donor's single BMU carries no bounded "
            f"{BOOT_COMPONENT_NAME} component — not the held stock "
            "package shape"
        )
    return span[boot.data_offset : boot.data_offset + boot.size]


def held_stock_p3_image(repo_root: Path | str, board_target: str) -> bytes:
    """Load the exact held stock p3 image for a rail, every pin verified.

    Chain of custody (read-only on research/): the held donor
    named by the rail's :data:`CV1835_STOCK_DONORS` row must exist and
    hash to its whole-file pin; the donor-kind chain (sd2nand tar → CIMG
    container, single BMU → BOOT.bin component, or merge BMU → CVCtrl
    partition → BOOT.bin component) must parse under the complete
    existing format contracts; and the extracted p3 image — the exact
    bytes a stock unit carries on p3 — must hash (first gzip member) to
    the REGISTERED admission reference with the registered first-member
    length. Any absence or mismatch refuses with the gap named; this
    loader never guesses, synthesizes, or cross-models.
    """
    descriptor = _donor_for(board_target)
    blob = _read_pinned_donor(Path(repo_root), descriptor)

    if descriptor.donor_kind == DONOR_KIND_SD2NAND_TAR_CIMG:
        # The landed s19kpro chain: tar member → CIMG v1 container →
        # payload at 0x80 (the bytes flashed to p3; the 0x80-byte CIMG
        # header does not land on p3).
        if not descriptor.tar_member:
            raise Cv1835AuthorError(  # pragma: no cover - descriptor law
                f"the {board_target} donor row is sd2nand-tar-cimg without "
                "a tar member — an incoherent descriptor; refuse"
            )
        try:
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
                member_info = tar.getmember(descriptor.tar_member)
                container = tar.extractfile(member_info).read()
        except (tarfile.TarError, KeyError) as error:
            raise HeldInputAbsentError(
                f"the held donor does not carry its {descriptor.tar_member} "
                f"member ({error}) — not the pinned sd2nand shape"
            ) from error
        # Reuse the complete existing CIMG format contract (header law,
        # LBA 0xa800, CRC32, gzip inner magic) — no ad-hoc parsing here.
        from dcent_toolbox.core.cv1835_bcb100_variant_evidence import (
            Cv1835VariantEvidenceError,
            _parse_cimg,
        )

        try:
            _parse_cimg(
                descriptor.tar_member, container, _sha256(container)
            )
        except Cv1835VariantEvidenceError as error:
            raise Cv1835AuthorError(
                f"the held {descriptor.tar_member} member failed the CIMG "
                f"format contract: {error}"
            ) from error
        image = container[0x80:]
        source = f"{descriptor.tar_member} CIMG payload"
    elif descriptor.donor_kind == DONOR_KIND_SINGLE_BMU:
        # The merge-split / FR-package chain: the donor file IS a single
        # BMU (the parser's full law incl. size + bitmap checks, applied
        # to the pinned bytes by the span helper); the BOOT.bin type-0
        # component is dd'd to p3 verbatim by §1.4's updateporc.sh.
        image = _boot_component_from_single_bmu_span(board_target, blob)
        source = f"{BOOT_COMPONENT_NAME} component"
    elif descriptor.donor_kind == DONOR_KIND_MERGE_BMU_CVCTRL:
        # The merge-release chain: merge BMU → the one CVCtrl partition
        # (whose 0x2601 preamble IS the inner single-BMU header) → its
        # BOOT.bin type-0 component.
        donor_path = Path(repo_root) / descriptor.donor_rel
        try:
            container = parse_bmu(donor_path)
        except ValueError as error:
            raise Cv1835AuthorError(
                f"the held {board_target} donor failed the merge-BMU "
                f"format contract: {error}"
            ) from error
        wanted = descriptor.cvctrl_variant
        hits = [
            p
            for p in container.partitions
            if p.variant_name == wanted and p.part_size > 0
        ]
        if len(hits) != 1:
            raise Cv1835AuthorError(
                f"the held {board_target} donor does not carry exactly one "
                f"{wanted} partition (found {len(hits)}) — not the pinned "
                "merge shape"
            )
        with donor_path.open("rb") as handle:
            handle.seek(hits[0].bmu_offset)
            span = handle.read(hits[0].part_size)
        image = _boot_component_from_single_bmu_span(board_target, span)
        source = f"{wanted}/{BOOT_COMPONENT_NAME} component"
    else:  # pragma: no cover - the kind table is closed
        raise Cv1835AuthorError(
            f"unknown donor kind {descriptor.donor_kind!r} for "
            f"{board_target} — the descriptor table is the only source"
        )

    _verify_weld(board_target, image, source)
    return image


def _admission_reference(
    board_target: str,
    stock_p3_references: Mapping[str, str] | None,
    stock_p3_first_member_lengths: Mapping[str, int] | None,
) -> tuple[str, int]:
    """The (sha, L) this compose welds to — registered rows only.

    The two override mappings mirror the admission evaluator's override
    semantics: a test may re-pin this row's OWN entry (sha and its exact
    length together), never borrow another model's — the lookup below
    reads only this board's key of each mapping.
    """
    references = dict(CV1835_STOCK_P3_REFERENCES)
    if stock_p3_references:
        references.update(stock_p3_references)
    lengths = dict(CV1835_STOCK_P3_FIRST_MEMBER_BYTES)
    if stock_p3_first_member_lengths:
        lengths.update(stock_p3_first_member_lengths)
    reference = references.get(board_target)
    length = lengths.get(board_target)
    if reference is None or length is None:
        raise Cv1835AuthorError(
            f"no registered admission reference for {board_target} — the "
            "package cannot weld to an unpinned stock span (the "
            "registration in cv1835_overlay_admission is the only source)"
        )
    return reference, length


def compose_overlay_package(
    board_target: str,
    stock_p3_image: bytes,
    payload_dir: Path | str,
    out_path: Path | str,
    *,
    version: str,
    stock_p3_references: Mapping[str, str] | None = None,
    stock_p3_first_member_lengths: Mapping[str, int] | None = None,
) -> Cv1835OverlayPackage:
    """Compose the DCENT overlay PACKAGE for a registered rail (authoring).

    ``board_target`` must be a registered, authoring-admitted install
    target with a registered donor row. ``stock_p3_image`` is the exact
    stock p3 bytes — the held donor capture (:func:`held_stock_p3_image`)
    or, at execution tier, a unit's verified p3 readback. Its FIRST
    member must hash to the registered admission reference for the rail
    (the weld; the two ``stock_p3_*`` override mappings mirror the
    admission evaluator's override semantics for tests — the row's own
    sha and its exact length together, never a cross-model stand-in).
    ``payload_dir`` is the DCENT_OS cvitek rootfs-overlay export for this
    board (must carry ``etc/dcentos/board_target`` == ``board_target``).
    The output package carries the runtime package, the appended startup
    member, and the typed manifest — every input sha256-pinned,
    ``install_mode=authoring_denied``.
    """
    key = board_target.strip().lower()
    descriptor = CV1835_STOCK_DONORS.get(key)
    if descriptor is None:
        raise HeldInputAbsentError(
            f"no registered held stock donor for {board_target} — the "
            "compose weld requires the rail's registered admission row "
            "and donor chain (never a cross-model stand-in)"
        )
    facts = CV1835_INSTALL_TARGETS.get(key)
    if facts is None or not facts.authoring_admitted:
        raise Cv1835AuthorError(
            f"{key} is not a registered, authoring-admitted install "
            "target — the facts row in cv1835_overlay_install is the "
            "only admission source"
        )
    reference, registered_length = _admission_reference(
        key, stock_p3_references, stock_p3_first_member_lengths
    )

    if type(stock_p3_image) is not bytes or not stock_p3_image:
        raise HeldInputAbsentError(
            "the exact stock p3 image bytes are required — the composition "
            "input is the held donor capture or a verified unit readback; "
            "an absent stock input is a named gap, never a synthesis"
        )
    first_end = _walk_first_member_end(stock_p3_image)
    observed_sha = _sha256(stock_p3_image[:first_end])
    if first_end != registered_length or observed_sha != reference:
        raise Cv1835AuthorError(
            f"the stock input's first member {observed_sha[:16]}…/L="
            f"{first_end} is not the registered admission reference "
            f"{reference[:16]}…/L={registered_length} for {key} — an "
            "unattributable p3 is not writable (the admission law). Gap: "
            "the input is not the held stock capture for this rail "
            "(wrong era, wrong model, or corrupted); held-media capture "
            "or a bench readback closes it"
        )
    tail = stock_p3_image[first_end:]
    if any(byte not in (0, 255) for byte in tail):
        raise Cv1835AuthorError(
            "the stock input carries a NONPADDING suffix beyond the first "
            "member — a virgin stock capture is required for the first "
            "install composition (incumbent suffixes are the update "
            "path's, cv1835_overlay_install/§5c, never this author's)"
        )

    payload = Path(payload_dir)
    if not payload.is_dir():
        raise HeldInputAbsentError(
            f"the runtime payload export dir {payload} does not exist — "
            "the DCENT_OS cvitek rootfs-overlay export is a required "
            "held input (its producer lands with the dcentos cv1835 "
            "board promotion; the gap is named, not papered over)"
        )
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    rail_suffix = key.removeprefix("cv1835-")

    # 1. The staged runtime package (the /nvdata/dcentos tree). Its payload
    #    contract + foreign-marker scan are enforced by the frozen builder.
    runtime_path = out.parent / ".compose-runtime.tar.gz"
    try:
        runtime = build_cv_overlay_package(
            payload, runtime_path, version=version, board_target=key
        )
        runtime_bytes = runtime_path.read_bytes()
    finally:
        runtime_path.unlink(missing_ok=True)
    boot_script_sha = runtime.manifest["boot_script_sha256"]

    # 2. The appended startup member, welded to the exact boot script this
    #    package ships: the S78 entry execs ${STAGE_ROOT}/${ENTRY_SCRIPT}
    #    only if present + executable (fail-open -> clean stock boot).
    startup = build_cv_minerfs_startup_payload(
        stock_p3_image,
        capacity_bytes=facts.capacity_bytes,
        board_target=key,
        expected_staged_entry_sha256=boot_script_sha,
    )
    if startup.manifest["required_staged_entry_sha256"] != boot_script_sha:
        raise Cv1835AuthorError(
            "the startup member's staged-entry weld does not match the "
            "runtime package's boot script — the package is incoherent"
        )
    append_offset = startup.manifest["append_offset"]
    merged_image = startup.image
    member_bytes = merged_image[append_offset:-1]  # strip the 0xff terminator

    manifest: dict[str, Any] = {
        "schema": "dcentos.cv1835-overlay-package.v1",
        "name": f"dcent-cv-overlay-{rail_suffix}",
        "version": version,
        "platform": "cv",
        "board_target": key,
        "package_kind": "cv1835-persistent-overlay-authoring",
        "install_mode": INSTALL_MODE_AUTHORING_DENIED,
        "persistent_route": PERSISTENT_ROUTE,
        "stage_root": STAGE_ROOT,
        "admission_weld": {
            "module": "dcent_toolbox.core.cv1835_overlay_admission",
            "board_target": key,
            "stock_p3_first_member_sha256": reference,
            "stock_p3_first_member_bytes": registered_length,
            "compile_time_line2": descriptor.compile_time_line2,
            # ADV-S21-06: the claim is earned ONLY against the registered
            # row (the un-overridden constant); a test-pinned override
            # marks itself honestly instead of claiming verification.
            "verified_at_compose": (
                reference == CV1835_STOCK_P3_REFERENCES.get(board_target)
            ),
            "held_stock_donor": {
                "path": descriptor.donor_rel,
                "sha256": descriptor.donor_sha256,
                "corroborating_copy": descriptor.corroborating_rel,
                "donor_kind": descriptor.donor_kind,
                "member": (
                    descriptor.tar_member
                    or BOOT_COMPONENT_NAME
                ),
                "container": descriptor.container,
                "era": descriptor.era_note,
            },
        },
        "appended_span_geometry": {
            "span_law": (
                "cvi_verify digest spans are length-delimited by the SIG "
                "partition's image-size record; an append strictly beyond "
                "the stock first member is verify-transparent by "
                "construction (CVITEK-DONOR-RE §3.5; desk tier + VNish "
                "13-cell production corroboration; bench confirmation "
                "stays an admission-tier fact per unit — risk R5)"
            ),
            "stock_first_member_bytes": first_end,
            "stock_first_member_sha256": reference,
            "append_offset": append_offset,
            "alignment_padding_bytes": startup.manifest["alignment_padding_bytes"],
            "startup_member_bytes": len(member_bytes),
            "startup_member_sha256": _sha256(member_bytes),
            "startup_entry": MINERFS_STARTUP_ENTRY,
            "startup_entry_mode": startup.manifest["startup_entry_mode"],
            "startup_script_sha256": startup.manifest["startup_script_sha256"],
            "required_staged_entry": ENTRY_SCRIPT,
            "required_staged_entry_sha256": boot_script_sha,
            "terminator_hex": startup.manifest["terminator_hex"],
            "merged_image_bytes": len(merged_image),
            "merged_image_sha256": _sha256(merged_image),
            "first_member_preserved_exactly": True,
            "partition_capacity_bytes": facts.capacity_bytes,
            "incumbent_scan_policy": INCUMBENT_SCAN_POLICY,
        },
        "inputs": [
            {
                "name": "stock_p3_image",
                "kind": "held-donor-capture",
                "bytes": len(stock_p3_image),
                "sha256": _sha256(stock_p3_image),
                "first_member_sha256": reference,
                "source": (
                    f"{descriptor.donor_rel}"
                    + (
                        f"#{descriptor.tar_member} (CIMG payload span"
                        + (
                            f"; corroborating copy {descriptor.corroborating_rel})"
                            if descriptor.corroborating_rel
                            else ")"
                        )
                        if descriptor.donor_kind == DONOR_KIND_SD2NAND_TAR_CIMG
                        else (
                            f" ({BOOT_COMPONENT_NAME} component"
                            + (
                                f"; corroborating copy {descriptor.corroborating_rel})"
                                if descriptor.corroborating_rel
                                else ")"
                            )
                        )
                    )
                ),
                # Key name frozen by the landed v1 manifest schema.
                "pin": {"donor_tar_sha256": descriptor.donor_sha256},
            },
            {
                "name": "runtime_payload_export",
                "kind": "dcentos-cvitek-rootfs-overlay-export",
                "board_target": key,
                "payload_sha256": runtime.manifest["payload_sha256"],
                "entry_script": ENTRY_SCRIPT,
                "boot_script_sha256": boot_script_sha,
                "source": "the DCENT_OS cvitek rootfs-overlay export (the "
                "board's payload producer lands with its promotion gate)",
            },
        ],
        "members": {
            RUNTIME_PACKAGE_MEMBER: "the staged runtime package "
            f"(lands at {STAGE_ROOT})",
            STARTUP_MEMBER_NAME: "the gzip'd newc member appended to p3 "
            "beyond the SIG-signed span (the wave-N device leg appends "
            "pad + this member + one 0xff byte)",
            PACKAGE_MANIFEST_NAME: "this typed manifest",
        },
        "signature_policy": (
            "unsigned authoring artifact — release signing (detached "
            "signatures under our own release key, every member) is the "
            "promotion-gate ceremony; the VNish two-level-RSA shape is "
            "the production reference (vnish_production_comparison)"
        ),
        "execution": {
            "authorizes_execution": False,
            "authorizes_device_write": False,
            "device_write_performed": False,
            "hardware_boot_or_mining_qualified": False,
            "install_denied_reason": PROMOTION_GATE_DENIAL,
        },
    }
    manifest_blob = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")

    out.unlink(missing_ok=True)
    with tarfile.open(out, "w:gz") as tar:
        for arcname, data, mode in (
            (RUNTIME_PACKAGE_MEMBER, runtime_bytes, 0o644),
            (STARTUP_MEMBER_NAME, member_bytes, 0o644),
            (PACKAGE_MANIFEST_NAME, manifest_blob, 0o644),
        ):
            info = tarfile.TarInfo(arcname)
            info.size = len(data)
            info.mode = mode
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))

    package = Cv1835OverlayPackage(
        path=out,
        manifest=manifest,
        runtime_manifest=dict(runtime.manifest),
        startup_manifest=dict(startup.manifest),
        stock_first_member_sha256=reference,
        members=(RUNTIME_PACKAGE_MEMBER, STARTUP_MEMBER_NAME, PACKAGE_MANIFEST_NAME),
        board_target=key,
    )
    # The paired images ride along (install-plan precedent) so the offline
    # rehearsal recomputes from the exact composition bytes.
    object.__setattr__(package, "_stock_image", stock_p3_image)
    object.__setattr__(package, "_merged_image", merged_image)
    object.__setattr__(package, "_runtime_bytes", runtime_bytes)
    return package


def evaluate_sig_span_transparency(
    image: bytes,
    *,
    first_member_bytes: int,
    first_member_sha256: str,
) -> dict[str, Any]:
    """Model the cvi_verify span law over a candidate merged p3 image.

    The verify span is ``image[:first_member_bytes]`` (the SIG-record
    length; desk model of CVI_VERIFY_MEMO + donor-RE §3.5). Transparent
    iff that span still hashes to the admitted stock reference — i.e. the
    appended overlay rides strictly beyond the verified span and the
    digest chain is intact. Pure bytes-in, verdict-out; the overlay
    content itself (member sha, decoded entry, terminator) is proven by
    the rehearsal, not by this span check.
    """
    reasons: list[str] = []
    if len(image) < first_member_bytes:
        reasons.append(
            "the image is shorter than the SIG-record span — it cannot "
            "carry the stock member it must preserve"
        )
    span = bytes(image[:first_member_bytes])
    span_sha = _sha256(span)
    if span_sha != first_member_sha256:
        reasons.append(
            f"the verify span sha256 {span_sha[:16]}… != the admitted "
            f"stock reference {first_member_sha256[:16]}… — this append "
            "would break the digest chain and hang the next boot in the "
            "deliberate cvi_verify loop (no auto-revert exists)"
        )
    return {
        "first_member_bytes": first_member_bytes,
        "verify_span_sha256": span_sha,
        "admitted_reference_sha256": first_member_sha256,
        "overlay_bytes_beyond_span": max(0, len(image) - first_member_bytes),
        "transparent": not reasons,
        "reasons": tuple(reasons),
        "tier": (
            "desk model of the SIG-record span law (CVI_VERIFY_MEMO "
            "disassembly + VNish production corroboration); bench "
            "confirmation is an admission-tier fact per unit (R5)"
        ),
    }


def simulated_clean_unit_observations(
    board_target: str,
    *,
    stock_first_member_sha256: str,
) -> dict[str, Any]:
    """The probe outputs of a simulated clean-stock unit of one rail.

    Desk simulation only (no bench claim): every observation mirrors
    :data:`ADMISSION_PROBE` against the registered stock law, with the
    compile_time line-2 discriminator taken from the rail's registered
    donor row (same build as the pinned reference) and the p3 first-member
    sha computed from the actual package input bytes. Tier honesty
    carried by the caller: real stock units read a NONZERO efuse shadow
    (Bitmain's blown anchor per 6822c0fb1) whose per-field classification
    the evaluator routes to the trust-anchor bench item — the all-zero
    shadow here is the evaluator's admit shape as landed, and the
    rehearsal report says so explicitly.
    """
    descriptor = _donor_for(board_target)
    return {
        "cpuinfo": 1,  # grep -c cv183x /proc/cpuinfo
        "kernel_release": STOCK_KERNEL_RELEASE,
        "compile_time_line2": descriptor.compile_time_line2,
        "gpt_first_lbas": dict(STOCK_GPT_FIRST_LBAS),
        "minerfs_sectors": MINERFS_SECTORS,
        # The ADV-S19 probe contract: a nonzero-byte COUNT over core
        # applets (head/base64/tr/wc — S22-2: one read, the bytes ride a
        # base64 capture) — no od shape exists on the stock busybox.
        "marker_head_counts": "4096 0",  # the ADV-S20 two-count contract
        "p3_first_member_sha256": stock_first_member_sha256,
        "incumbent_vnish": "absent",
        "incumbent_bos_ram": "absent",
        "fw_info": "",
        "efuse_shadow": "0" * 64,  # see docstring: the evaluator's admit shape
    }


def rehearse_overlay_authoring(package: Cv1835OverlayPackage) -> dict[str, Any]:
    """The offline rehearsal: compose-proof, plan dry-run, span law, probe.

    Proves, with zero device contact: (1) the composed package re-derives
    the install plan's merged image byte-exactly (the author/plan weld);
    (2) the existing offline install twin runs the plan end-to-end on a
    file-backed 32 MiB p3 (install lands, backup roundtrip restores stock
    byte-exactly); (3) the SIG-span transparency law holds over the merged
    image (the stock first-member sha still verifies through the appended
    overlay); (4) the admission probe contract evaluates a simulated
    clean unit to ADMIT for this exact package input. Any failure raises
    :class:`Cv1835AuthorError` naming the broken law — a rehearsal is a
    proof, not a vibe.
    """
    board = package.board_target
    stock = package._stock_image  # type: ignore[attr-defined]
    merged = package._merged_image  # type: ignore[attr-defined]
    geometry = package.manifest["appended_span_geometry"]
    reference = package.stock_first_member_sha256
    first_member_bytes = geometry["stock_first_member_bytes"]

    # (1) Install-plan dry-run: the plan authored from the same stock
    #     bytes must produce the identical merged image (deterministic
    #     member build) and stay execution-denied.
    try:
        plan = plan_cv1835_overlay_install(
            board,
            stock,
            expected_staged_entry_sha256=geometry["required_staged_entry_sha256"],
        )
    except Cv1835InstallPlanError as error:
        raise Cv1835AuthorError(
            f"the install-plan dry-run refused a package this module "
            f"composed: {error} — the author and the plan law disagree"
        ) from error
    plan_weld = {
        "plan_board": plan.manifest["board_key"] == board,
        "stock_image_sha256_matches": (
            plan.manifest["stock_image_sha256"] == _sha256(stock)
        ),
        "merged_image_sha256_matches": (
            plan.manifest["merged_image_sha256"] == geometry["merged_image_sha256"]
        ),
        "startup_entry_is_s78dcentos": (
            plan.manifest["startup_entry"] == MINERFS_STARTUP_ENTRY
        ),
        "authorizes_execution": plan.manifest["authorizes_execution"],
        "authorizes_device_write": plan.manifest["authorizes_device_write"],
    }
    if not all(
        plan_weld[key]
        for key in (
            "plan_board",
            "stock_image_sha256_matches",
            "merged_image_sha256_matches",
            "startup_entry_is_s78dcentos",
        )
    ):
        raise Cv1835AuthorError(
            f"the install-plan dry-run does not weld to the composed "
            f"package: {plan_weld}"
        )
    if plan_weld["authorizes_execution"] or plan_weld["authorizes_device_write"]:
        raise Cv1835AuthorError(
            "the install-plan dry-run authorizes execution — the "
            "promotion gate stamps are load-bearing and must hold"
        )

    # (2) The offline twin against a file-backed 32 MiB p3 (erased tail =
    #     0xff, the VNish no-arg erase shape, with the stock capture laid
    #     over it — the honest model of a stock unit's window).
    capacity = package.manifest["appended_span_geometry"]["partition_capacity_bytes"]
    device = bytearray(b"\xff" * capacity)
    device[: len(stock)] = stock
    twin = rehearse_cv1835_overlay_install(plan, device, merged)
    twin_report = {
        key: twin[key]
        for key in (
            "install_completed",
            "merged_landed",
            "startup_entry_present_in_written",
            "revert_completed",
            "guards_tripped_as_intended",
            "authorizes_execution",
        )
    }
    if not (
        twin_report["install_completed"]
        and twin_report["merged_landed"]
        and twin_report["startup_entry_present_in_written"]
        and twin_report["revert_completed"]
    ):
        raise Cv1835AuthorError(
            f"the offline install twin failed on the composed package: "
            f"{twin_report} (twin error: {twin.get('install_error')}, "
            f"revert error: {twin.get('revert_error')})"
        )

    # (3) The SIG-span transparency law over the merged image.
    span = evaluate_sig_span_transparency(
        merged,
        first_member_bytes=first_member_bytes,
        first_member_sha256=reference,
    )
    if not span["transparent"]:
        raise Cv1835AuthorError(
            f"the merged image is not SIG-span transparent: {span['reasons']}"
        )
    # The appended member must be byte-exact in the merged image and the
    # decoded second member must be OUR startup archive (concatenated-
    # member unpack law: the kernel walks both members).
    member_bytes = merged[geometry["append_offset"] : -1]
    if _sha256(member_bytes) != geometry["startup_member_sha256"]:
        raise Cv1835AuthorError(
            "the appended member in the merged image does not match the "
            "package's startup member — incoherent composition"
        )
    decoded_second = gzip.decompress(member_bytes)
    if MINERFS_STARTUP_ENTRY.encode() not in decoded_second:
        raise Cv1835AuthorError(
            "the appended member does not decode to the S78dcentos "
            "startup entry — the boot hook is not what was composed"
        )

    # (4) The admission probe contract, simulated clean against THIS
    #     package's stock input (the sha the device probe would observe).
    #     The evaluation welds to the package's own admitted reference —
    #     which, for a held-corpus composition, IS the registered row.
    observations = simulated_clean_unit_observations(
        board,
        stock_first_member_sha256=reference,
    )
    # ADV-S21-06: the rehearsal welds to the REGISTERED row — the OLD
    # shape fed the package's own reference back into the evaluator,
    # making the check circular (a manifest lying about its sha verified
    # against itself). A HELD composition (reference == the registered
    # row) must ADMIT under the unoverridden evaluator; a TEST-PINNED
    # composition (synthetic donor under an override) cannot honestly
    # claim the registered weld and is marked as such instead of passing.
    if reference == CV1835_STOCK_P3_REFERENCES.get(board):
        verdict = evaluate_cv1835_admission(board, observations)
    else:
        verdict = None  # test-pinned: reported, never claimed
    registered_probe_length = CV1835_STOCK_P3_FIRST_MEMBER_BYTES.get(board)
    probe_report = {
        "simulated": True,
        "verdict_kind": verdict.kind if verdict is not None else "test-pinned-skipped",
        "reasons": verdict.reasons if verdict is not None else (
            "the composition welds a TEST-PINNED reference override, not "
            "the registered row — the registered-weld admit check is "
            "skipped and never claimed (ADV-S21-06)"
        ),
        "probe_resolves_first_member_end": any(
            registered_probe_length is not None
            and str(registered_probe_length) in command
            for _, command in admission_probe_for(board)
        ),
        "tier": (
            "desk simulation of the probe contract as landed — bench "
            "probe pass per unit remains the verdict input; real stock "
            "units read a nonzero efuse shadow (Bitmain anchor, "
            "6822c0fb1) whose classification the evaluator routes to "
            "the trust-anchor bench item"
        ),
    }
    if (verdict is None or verdict.kind != "admit") or not probe_report["probe_resolves_first_member_end"]:
        if verdict is not None:
            raise Cv1835AuthorError(
                f"the simulated clean unit does not admit under the probe "
                f"contract: {probe_report}"
            )

    return {
        "schema": "dcentos.cv1835-overlay-authoring-rehearsal.v1",
        "board_target": board,
        "package_manifest_schema": package.manifest["schema"],
        "install_mode": package.manifest["install_mode"],
        "install_plan_dry_run": plan_weld,
        "offline_twin": twin_report,
        "sig_span_transparency": span,
        "admission_probe_simulated": probe_report,
        "device_contact": "none",
        "device_writes": 0,
        "authorizes_execution": False,
        "rehearsal_passed": True,
    }


def vnish_production_comparison() -> dict[str, Any]:
    """The production-CV-overlay comparison target vs this authoring tier.

    What a shipping CV overlay actually carries (held VNish 1.3.6, sha
    pinned) against what our authoring package ships — the gaps named as
    promotion-gate items, never papered over.
    """
    return {
        "production_reference": dict(VNISH_1_3_6_PRODUCTION_SHAPE),
        "authoring_package": {
            "members": 3,
            "structure": {
                RUNTIME_PACKAGE_MEMBER: "staged runtime package (unsigned)",
                STARTUP_MEMBER_NAME: "appended startup member (unsigned)",
                PACKAGE_MANIFEST_NAME: "typed manifest "
                f"(install_mode={INSTALL_MODE_AUTHORING_DENIED})",
            },
            "persistence": PERSISTENT_ROUTE
            + " — desk-proven only (offline rehearsal)",
        },
        "gaps_until_production": [
            "release signatures: every member detached-signed under our "
            "own release key + on-device verify (VNish two-level RSA is "
            "the reference shape; ours is the promotion-gate ceremony)",
            "on-device executor: the runme-class leg that admits, "
            "verifies, backs up, appends, readbacks — the gated wave-N "
            "artifact this module refuses to be",
            "bench tier: the SIG-span law and the concatenated-member "
            "unpack confirmed on a bench unit (admission probe pass), "
            "not just desk-modeled",
        ],
        "clean_room": (
            "no VNish byte rides inside our package (foreign-marker "
            "scan, Unlocker2 precedent); the comparison is structural"
        ),
    }


def stage_package_to_device(board_target: str, *_args: Any, **_kwargs: Any) -> NoReturn:
    """EXECUTION-DENIED: no staging surface exists at the authoring tier."""
    raise AuthoringExecutionDeniedError(
        f"staging the {board_target} overlay package to a device is "
        f"refused — {PROMOTION_GATE_DENIAL}. The gated wave-N transport "
        "leg over dcent_toolbox/transport/ssh_session.py is the only "
        "lawful surface, and it does not exist yet by design"
    )


def apply_startup_member_to_device(
    board_target: str, *_args: Any, **_kwargs: Any
) -> NoReturn:
    """EXECUTION-DENIED: no p3 write surface exists at the authoring tier."""
    raise AuthoringExecutionDeniedError(
        f"appending the {board_target} startup member to a device p3 is "
        f"refused — {PROMOTION_GATE_DENIAL}. p3 writes are append-only "
        "beyond the verified stock first member, behind gate token + "
        "verified package signatures + probe pass (CVITEK-DONOR-RE "
        "§5e.6) — none of which exist at this tier by design"
    )
