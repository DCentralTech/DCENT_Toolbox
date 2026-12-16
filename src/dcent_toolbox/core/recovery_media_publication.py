# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""The per-rail recovery-media catalog — the E4 parity answer.

ePIC's September 2026 move (EPIC-SEPT2026-ACQUISITION.md §6, cell E4) was to
publish ready-made per-rail recovery images: every rail on their download
page carries an ``sdrecovery`` whole-image SD artifact next to the update
zip.  DCENT_OS already *has* the underlying artifacts — the release set
stages per-model native SD images, the toolbox composes rescue cards and
materializes donor recovery media — but no single signed document tells an
operator, per rail, what the recovery story is.  This module is that
document's source of truth.

What the catalog is
===================
A typed roster of **every** recovery lane: for each board target, which
recovery media exist, whether they are staged in the public release set,
composed locally by an operator procedure, deferred pending license review,
local-emission-only, dormant, or refused outright.  The signed projection
of this roster (``scripts/release_recovery_media.py``) is the DCENT
equivalent of ePIC's per-rail sdrecovery download rows.

Honesty laws (pinned by tests)
==============================
* ``staged`` rows exist in the release set and are DCENT-authored bytes
  only — no vendor-donor artifact is ever published through this catalog.
* The staged cross-check runs in BOTH directions against the canonical
  release-producer table: every native-sd / sd-payload producer row must
  appear here (the parity pin), and every staged row must match its exact
  producer filename and kind.
* ``local_emission_only`` rows (verbatim VNish / Bitmain donor bytes) never
  carry a release artifact filename — the toolbox emits them from locally
  held bytes, and the releases never redistribute third-party firmware.
* Refusals name their reason.  No rail is silently absent.

No device, no network
=====================
This module is a pure host-side catalog.  It never opens a block device,
never contacts a miner, and never copies bytes — the producers it names do
that work under their own gates.
"""

from __future__ import annotations

from typing import Optional

INDEX_PROFILE = "dcentos.recovery-media-index/v1"
MAX_ENTRIES = 64
MAX_TARGETS_PER_ENTRY = 64

# Closed vocabularies — a row outside these refuses.
POSTURES = (
    "staged",               # fixed artifact in the public release set
    "operator_composed",    # published procedure; operator holds/composes the media
    "deferred_license_review",  # hybrid media exists; publication deferred
    "local_emission_only",  # verbatim third-party donor bytes; never redistributed
    "dormant",              # builder exists, unwired (no CLI / no importer)
    "refused",              # no recovery-media path for this rail; reason stated
)
SOURCE_LAWS = (
    "dcent_native",          # every byte authored by DCENT
    "hybrid_donor_boot",     # vendor boot chain + DCENT payload
    "vendor_donor_verbatim", # verbatim third-party image bytes
    "vendor_burn_inputs",    # vendor burn-card inputs (Amlogic class)
    "planner_only",          # desk-side plan/rehearse; no media emitted yet
    "held_workspace",        # exact held components; no bootable image
)
MEDIA_KINDS = (
    "dcent_native_sd",        # DCENT-native bootable SD image
    "sd_payload_tar",         # staged SD payload tar (bb lane)
    "rescue_card",            # composed whole-disk rescue card (per-card keys)
    "ram_recovery_runtime",   # SSH RAM-recovery client session
    "donor_verbatim_sd",      # verbatim donor SD image (recovery_media)
    "hybrid_sd",              # donor boot chain carrying a DCENT payload
    "vendor_stock_recovery",  # operator-held vendor stock recovery image
    "ramdisk_replace_window", # era-A mtd1 ramdisk-replace window
    "vendor_burn_inputs",     # Amlogic vendor burn inputs (not bootable media)
    "recovery_payload_bundle",# in-memory payload builder (Nano 3 class)
    "held_workspace",         # exact held component workspace (BCB100 class)
    "family_refusal",         # the refusal marker row itself
)
ROLES = ("rescue", "trial_boot", "restore_to_stock", "install", "recovery_runtime")
FAMILIES = ("am1", "am2", "am3", "cvitek", "whatsminer", "nano3", "stm32mp15")

_ENTRY_REQUIRED = ("board_targets", "family", "media_kind", "posture", "roles", "note")
_ENTRY_OPTIONAL = (
    "source_law", "release_producer", "artifact_kind", "artifact_filename",
    "procedure", "reason",
)
_ARTIFACT_KINDS = {"native-sd-image", "sd-payload-tar"}


class RecoveryMediaCatalogError(Exception):
    """A catalog-law violation. Refusals are deliverables."""


def _e(
    board_targets: tuple[str, ...],
    family: str,
    media_kind: str,
    posture: str,
    source_law: Optional[str],
    roles: tuple[str, ...],
    note: str,
    *,
    release_producer: Optional[str] = None,
    artifact_kind: Optional[str] = None,
    artifact_filename: Optional[str] = None,
    procedure: Optional[str] = None,
    reason: Optional[str] = None,
) -> dict:
    entry = {
        "board_targets": list(board_targets),
        "family": family,
        "media_kind": media_kind,
        "posture": posture,
        "roles": list(roles),
        "note": note,
    }
    if source_law is not None:
        entry["source_law"] = source_law
    if release_producer is not None:
        entry["release_producer"] = release_producer
    if artifact_kind is not None:
        entry["artifact_kind"] = artifact_kind
    if artifact_filename is not None:
        entry["artifact_filename"] = artifact_filename
    if procedure is not None:
        entry["procedure"] = procedure
    if reason is not None:
        entry["reason"] = reason
    return entry


def _staged(board_target: str, artifact_filename: str, roles: tuple[str, ...], note: str) -> dict:
    """A staged native-SD rail. The producer id equals the board target."""
    return _e(
        (board_target,), "am2" if board_target.startswith("am2") else "am1",
        "dcent_native_sd", "staged", "dcent_native", roles, note,
        release_producer=board_target, artifact_kind="native-sd-image",
        artifact_filename=artifact_filename,
    )


_AM1_STAGED = (
    "am1-s9i", "am1-s9j", "am1-s9se", "am1-s9k", "am1-t9plus", "am1-s15", "am1-t15",
)
_AM2_STAGED = (
    ("am2-s17p", "dcentos-s17pro-sd.img"),
    ("am2-s17plus", "dcentos-s17plus-sd.img"),
    ("am2-t17", "dcentos-t17-sd.img"),
    ("am2-t17plus", "dcentos-t17plus-sd.img"),
    ("am2-s19pro", "dcentos-s19pro-sd.img"),
    ("am2-s19", "dcentos-s19-sd.img"),
    ("am2-t19", "dcentos-t19-sd.img"),
    ("am2-s19a", "dcentos-s19a-sd.img"),
    ("am2-s19plus", "dcentos-s19plus-sd.img"),
    ("am2-t17e", "dcentos-sd.img"),
    ("am2-s17e", "dcentos-sd.img"),
)

_XIL_STOCK = (
    "am2-xil-s17", "am2-xil-t17", "am2-xil-l7", "am2-xil-s19", "am2-xil-s19j",
    "am2-xil-s19jpro", "am2-xil-s19pro", "am2-xil-s19xp", "am2-xil-t19",
    "am2-xil-t21", "am2-xil-s21-hydro", "am2-xil-s19-88", "am2-xil-s19-hydro",
    "am2-xil-s19a", "am2-xil-s19apro", "am2-xil-s19e-xp-hydro", "am2-xil-s19i",
    "am2-xil-s19j-plus", "am2-xil-s19j-xp", "am2-xil-s19jpro-plus",
    "am2-xil-s19kpro", "am2-xil-s19pro-a", "am2-xil-s19pro-hydro",
    "am2-xil-s19pro-hydro-120", "am2-xil-s19pro-plus-hydro",
    "am2-xil-s19xp-hydro", "am2-xil-s21plus-hydro", "am2-xil-s21xp-hydro",
    "am2-xil-t19-hydro", "am2-xil-t19pro-hydro",
)
_VNISH_AM1 = ("s9", "s17")
_VNISH_AM2 = ("s19-xil", "s19j-xil", "s21-hydro-xil", "t21-xil")
_VNISH_AM3 = (
    "s19j-bb", "s19jpro-bb", "s19j-plus-aml", "s19jpro-aml", "s21-aml",
    "t21-aml", "s19jpro-cv", "s21plus-hydro-cv",
)
_CV_RAILS = (
    "cv1835-s19jpro", "cv1835-s19kpro", "cv1835-s19xp", "cv1835-s21plus-hydro",
    "cv1835-t21", "cv1835-u3s19xph", "cv1835-u3s19xpplush",
)
_BCB100_VARIANTS = ("s19kpro", "s19xp", "t21", "s19j-xp", "s19pro")


def _build_roster() -> tuple[dict, ...]:
    entries: list[dict] = []
    for target in _AM1_STAGED:
        entries.append(_staged(
            target, "dcentos-sd.img", ("trial_boot", "rescue"),
            "Per-model DCENT-native SD image in the public release set "
            "(sd_trial_boot_only route).",
        ))
    for target, filename in _AM2_STAGED:
        entries.append(_staged(
            target, filename, ("trial_boot", "rescue"),
            "Per-model DCENT-native SD image in the public release set "
            "(sd_trial_boot_only route).",
        ))
    entries += [
        # --- am1 procedure / deferred / local-only lanes ---
        _e(("am1-s9",), "am1", "donor_verbatim_sd", "local_emission_only",
           "vendor_donor_verbatim", ("restore_to_stock",),
           "Verbatim Braiins AM1/S9 donor SD image, emitted byte-for-byte from "
           "locally held bytes. The classic aliases s9i/s9j resolve here. Never "
           "redistributed through DCENT releases.",
           procedure="dcent recovery media am1-s9"),
        _e(("am1-s9i", "am1-s9j"), "am1", "hybrid_sd",
           "deferred_license_review", "hybrid_donor_boot",
           ("rescue", "restore_to_stock"),
           "AM1 legacy recovery media: pinned vendor boot chain carrying the "
           "held DCENT S9 legacy payload. Publication deferred pending license "
           "posture review of the vendor boot-chain bytes. Add --output with a "
           "new regular image path to prepare the verified host artifact.",
           procedure="dcent sdcard am1-artifact --board-target <target> --bundle <exact-bundle> --json"),
        _e(("am1-s9d",), "am1", "hybrid_sd",
           "deferred_license_review", "hybrid_donor_boot",
           ("rescue", "restore_to_stock"),
           "Prepare a local S9 Dual host image with the exact held 3.8.6 ZIP "
           "and first-party bundle. Add --output and a new image path. After "
           "transfer, run am1-artifact with --verify-image, --recovery-archive "
           "and --image-sha256 from the original preparation.",
           procedure="dcent sdcard am1-artifact --board-target am1-s9d --bundle <exact-bundle> "
                     "--recovery-archive <s9d-3.8.6.zip> --json"),
        _e(("am1-t9plus",), "am1", "hybrid_sd",
           "deferred_license_review", "hybrid_donor_boot",
           ("rescue",),
           "Prepare a local T9+ host image using the exact held VNish 3.9 ZIP "
           "or t9+0-SD-20Tools.zip plus the pinned DCENT S9 legacy bundle. "
           "Add --output with a new image path. To verify a transferred image, "
           "use --verify-image with the donor ZIP and independently retained --image-sha256.",
           procedure="dcent sdcard am1-artifact --board-target am1-t9plus --bundle <exact-bundle> "
                     "--recovery-archive <t9plus-recovery.zip> --json"),
        _e(("am1-s11", "am1-s15", "am1-t15"), "am1", "hybrid_sd",
           "deferred_license_review", "hybrid_donor_boot",
           ("rescue", "restore_to_stock"),
           "AM1 sibling rails (S11/S15/T15): the typed held sibling-evidence "
           "bundles and the BM1391 native-SD prepare/recovery on the qualified "
           "input image (data-partition preserving on update). Same deferred "
           "hybrid posture.",
           procedure="dcent sdcard am1-sibling-artifact <target> | "
                     "dcent sdcard bm1391 <operation> (S15/T15)"),
        _e(("am1-s9se", "am1-s9k"), "am1", "hybrid_sd",
           "deferred_license_review", "hybrid_donor_boot",
           ("rescue", "restore_to_stock"),
           "C43 (S9 SE / S9k) native-SD prepare/recovery derived byte-exact "
           "from a qualified vendor image. Deferred for the same hybrid reason.",
           procedure="dcent sdcard c43 <operation>"),
        # --- am2 lanes beyond the staged set ---
        _e(("am2-s19j",), "am2", "dcent_native_sd", "operator_composed",
           "dcent_native", ("trial_boot", "rescue"),
           "DCENT-native S19J Pro SD image built on the host from the sealed "
           "builder script; per-model publishment pending its release-set "
           "producer row.",
           procedure="dcent sdcard am2-build am2-s19j"),
        _e(("am2-s19j", "am2-s19pro", "am2-s17p", "s21-hydro-xil", "t21-xil"),
           "am2", "donor_verbatim_sd", "local_emission_only",
           "vendor_donor_verbatim", ("restore_to_stock",),
           "Verbatim donor SD images (Braiins AM2 donors and VNish raw-disk "
           "installers) emitted byte-for-byte from locally held bytes. VNish "
           "bytes are proprietary: local emission only, never redistributed.",
           procedure="dcent recovery media <target>"),
        _e(_XIL_STOCK, "am2", "vendor_stock_recovery", "operator_composed",
           "vendor_donor_verbatim", ("restore_to_stock",),
           "Thirty exact Bitmain stock Xilinx recovery profiles, materialized "
           "byte-identical from operator-held archives under explicit "
           "acknowledgement. Operator-held bytes: never redistributed.",
           procedure="dcent recovery xilinx <target> --execute "
                     "--acknowledge-vendor-nand-installer"),
        _e(("am2-s19j", "am2-s19pro"), "am2", "hybrid_sd",
           "local_emission_only", "hybrid_donor_boot",
           ("trial_boot", "rescue"),
           "License review closed NEGATIVE 2026-11-05: the xilinx-dcent "
           "donor boot chain is the VNish 1.2.6 raw-disk installer "
           "(ANTHILLOS + custom boot.bin, donor 0d6442db1d490573492c…); "
           "VNish ToS forbids copy/distribute. Evidence: RECOVERY-MEDIA-"
           "LICENSE-POSTURE.md (round5-armada).",
           procedure="dcent sdcard xilinx-dcent <target>"),
        _e(("am2-s17e", "am2-s17plus", "am2-t17", "am2-t17e", "am2-t17plus",
            "am2-xil-s17-original"), "am2", "held_workspace",
           "local_emission_only", "vendor_donor_verbatim",
           ("restore_to_stock",),
           "X17 held-archive materializer: exact host files from six held "
           "vendor archives (registry-only lane). Local emission only.",
           procedure="dcent_toolbox.core.am2_x17_inner_media "
                     "(registry lane; no CLI)"),
        _e(("am2-s19", "am2-s19pro", "am2-s19j", "am2-s19jpro", "am2-t19"),
           "am2", "ramdisk_replace_window", "dormant", "planner_only",
           ("rescue",),
           "Era-A stock-Zynq ramdisk-replace route (N2-GATE corrected law: "
           "stock U-Boot checks only the uImage CRC32 pair). Plan/rehearse "
           "library landed; no CLI importer yet.",
           procedure="dcent_toolbox.core.stock_zynq_ramdisk_replace "
                     "(library; no CLI)"),
        _e(_VNISH_AM1, "am1", "hybrid_sd", "local_emission_only",
           "hybrid_donor_boot", ("install", "rescue"),
           "VNish payload-swap media, legacy AM1 SKUs. License review closed "
           "NEGATIVE 2026-11-05: the VNish v1.2.6 batch donor is proprietary; "
           "ToS forbids copy/distribute. Evidence: RECOVERY-MEDIA-LICENSE-"
           "POSTURE.md (round5-armada).",
           procedure="dcent sdcard install --from-vnish <sku>"),
        _e(_VNISH_AM2, "am2", "hybrid_sd", "local_emission_only",
           "hybrid_donor_boot", ("install", "rescue"),
           "VNish payload-swap media, Xilinx SKUs. License review closed "
           "NEGATIVE 2026-11-05 (VNish ToS forbids copy/distribute). "
           "Evidence: RECOVERY-MEDIA-LICENSE-POSTURE.md (round5-armada).",
           procedure="dcent sdcard install --from-vnish <sku>"),
        _e(_VNISH_AM3, "am3", "hybrid_sd", "local_emission_only",
           "hybrid_donor_boot", ("install", "rescue"),
           "VNish payload-swap media, bb/aml/cv SKUs. License review closed "
           "NEGATIVE 2026-11-05 (VNish ToS forbids copy/distribute). "
           "Evidence: RECOVERY-MEDIA-LICENSE-POSTURE.md (round5-armada).",
           procedure="dcent sdcard install --from-vnish <sku>"),
        # --- am3 beaglebone ---
        _e(("am3-bb-s19jpro",), "am3", "sd_payload_tar", "staged",
           "dcent_native", ("install", "rescue"),
           "The staged am3-bb SD payload tar in the public release set "
           "(operator_staged route).",
           release_producer="am3-bb-s19jpro", artifact_kind="sd-payload-tar",
           artifact_filename="dcentos-am3-bb-s19jpro-sdcard.tar"),
        _e(("am3-bb-s19jpro",), "am3", "rescue_card", "operator_composed",
           "dcent_native", ("rescue",),
           "BBCtrl whole-disk rescue card: FAT DCENTRESCUE + ext4 backup "
           "partition, composed locally with per-card Ed25519 transport and "
           "operator keys. Per-card keys are local operator material by law — "
           "the card is composed, never published pre-keyed.",
           procedure="dcent bb-recovery-media compose"),
        _e(("am3-bb-s19jpro",), "am3", "ram_recovery_runtime",
           "operator_composed", "dcent_native", ("recovery_runtime",),
           "The SSH RAM-recovery client: an authenticated recovery-only "
           "runtime session over the resident bootloader, no media needed.",
           procedure="dcent recovery bb-runtime"),
        # --- am3 amlogic ---
        _e(("am3-s19k",), "am3", "vendor_burn_inputs", "operator_composed",
           "vendor_burn_inputs", ("restore_to_stock",),
           "Amlogic vendor burn-card inputs (aml_sdc_burn.ini, "
           "aml_sdc_burn.UBOOT.ENC, aml_upgrade_package_enc.img) materialized "
           "from held vendor archives. The AXG rail is RSA/AES OTP-locked: "
           "there is no vendor SD-recovery image to publish — burn inputs are "
           "the whole story on this family.",
           procedure="dcent recovery amlogic-vendor --execute"),
        # --- cvitek ---
        _e(_CV_RAILS, "cvitek", "family_refusal", "refused", None,
           ("rescue",),
           "No CV1835 recovery media is admitted: the family is eMMC-first, "
           "recovery runs through the p3-append overlay admission lane "
           "(cv1835_overlay_admission) instead of SD media.",
           reason="eMMC-first family; recovery is the p3-append admission "
                  "lane, not bootable media"),
        _e(_BCB100_VARIANTS, "cvitek", "held_workspace", "dormant",
           "held_workspace", ("rescue",),
           "CV1835 stock-board recovery workspace (the module filename "
           "cv1835_bcb100_recovery_plan borrows the BCB100 label; this is "
           "NOT the Braiins STM32MP157 BCB100 board — see the stm32mp15 "
           "rail): exact held components (gpt.img, fip.bin, ramboot.itb, "
           "partition XML) with a non-executable plan. No bootable image is "
           "admitted (analysis-only branch).",
           procedure="dcent_toolbox.core.cv1835_bcb100_recovery_plan "
                     "(registry lane; no CLI)"),
        _e(("cv1835-s19kpro", "cv1835-s19xp", "cv1835-s19jxp", "cv1835-s19pro"),
           "cvitek", "held_workspace", "operator_composed", "held_workspace", ("restore_to_stock",),
           "Prepare the original stock CIMG members and their decoded p1, p3 and p4 inputs "
           "in a local directory. Verify the result against the board's pinned stock archive.",
           procedure="dcent recovery cvitek-emmc inspect|prepare|resume|verify"),
        # --- whatsminer ---
        _e(("whatsminer-m60s",), "whatsminer", "family_refusal", "refused",
           None, ("rescue",),
           "No WhatsMiner recovery media exists in any DCENT corpus: the H616 "
           "NeedUpgradeAgain payload is held as evidence (md5-pinned, never "
           "materialized) and the M60S row is evidence-only. Phase-0 UART is "
           "the operator gate that unlocks this family — the scripted witness "
           "ceremony landed 2026-11-06 (dcent whatsminer-phase0; one bench "
           "session closes six identity gates).",
           reason="evidence-only family; Phase-0 UART witness is the operator "
                  "gate (G-A class) — ceremony tooling ready, bench pending"),
        # --- nano3 ---
        # Round-5 G3 (2026-11-06) registered the family's evidence-retained
        # row (board_desc.rs avalon-nano3s). Round-5 G4 (2026-11-06, same
        # gapmap) woke the dormant builder: the medium writer + CLI importer
        # landed (nano3_recovery_medium_writer + `dcent nano3-recovery`), so
        # the cell upgrades dormant → operator_composed. Two halves of G4
        # stay refused and are named in the note: the fixture-latched
        # physical-medium receipt flow (bench-gated) and publication of
        # donor-embedding recovery media (operator/license).
        _e(("nano3",), "nano3", "recovery_payload_bundle", "operator_composed",
           "hybrid_donor_boot", ("rescue", "restore_to_stock"),
           "Round-5 G4: the recovery medium is now operator-composed — "
           "dcent nano3-recovery build emits the hash-bounded payload medium "
           "(stock-rootfs rollback kdimg + pinned READ_LBA loader + tools + "
           "keys + journal) as host files; import re-verifies and extracts "
           "for the kburn rail. Still refused: physical two-medium fixture "
           "receipts (bench-gated); publication of donor-embedding media "
           "(operator/license).",
           procedure="dcent nano3-recovery plan|build|inspect|import"),
        # --- stm32mp15 (BCB100 held workspace; the UMC corpus is evidence) ---
        # Round-5 registration (2026-11-06, BCB100-UMC-REGISTRATION.md
        # §4.2): the cell upgrades from the empty family_refusal to a
        # held_workspace/dormant row that names its own unlock — mirroring
        # the cvitek sibling lane above. The row's registry tier moved to
        # EvidenceRetainedNotImplemented the same session; no media artifact
        # is admitted here.
        _e(("bcb100-s19jpro",), "stm32mp15", "held_workspace", "dormant",
           "held_workspace", ("rescue",),
           "STM32MP15 held-component workspace: the Braiins BCB100 "
           "open-hardware package + bos-build ii1 selectors (no bootable "
           "DCENT image), and the ePIC UMC (STM32MP153A) powerplay "
           ".swu/sdrecovery rail corpus held as competitor evidence. Two "
           "different boards in one SoC family — see "
           "BCB100-UMC-REGISTRATION.md. Planner is analysis-only.",
           procedure="dcent_toolbox.core.cv1835_bcb100_recovery_plan "
                     "plan_bcb100_recovery_bootstrap (registry lane; no CLI)",
           reason="no DCENT rail on this family yet; components held, unit "
                  "acquisition + Phase-0 bench probe are the unlock"),
    ]
    return tuple(entries)


def _sorted_entries(entries: tuple[dict, ...]) -> list[dict]:
    return sorted(
        entries,
        key=lambda e: (e["family"], e["media_kind"], e["board_targets"][0]),
    )


def _summary_for(entries: list[dict]) -> dict:
    summary: dict[str, int] = {posture: 0 for posture in POSTURES}
    for entry in entries:
        summary[entry["posture"]] += 1
    return {
        "entries": len(entries),
        "by_posture": summary,
        "staged_rails": sum(
            len(e["board_targets"]) for e in entries
            if e["posture"] == "staged"
        ),
    }


def recovery_media_index() -> dict:
    """The catalog document (pure; deterministic; no I/O).

    The publication step (``release_recovery_media.py``) adds the emitting
    checkout's ``source_commit`` before signing, binding the signature to
    the code that produced the roster.
    """
    entries = _sorted_entries(_build_roster())
    return {
        "profile": INDEX_PROFILE,
        "rails": entries,
        "summary": _summary_for(entries),
    }


def canonical_index_bytes(document: dict) -> bytes:
    """The exact bytes a signature covers (sorted, compact, newline-ended)."""
    import json

    return (
        json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")


def cross_check_producers(
    document: dict, producers: list[dict]
) -> list[str]:
    """Bidirectional drift check against the release-producer table.

    ``producers`` rows carry ``board_target``, ``artifact_kind`` and
    ``artifact_filename`` (the release_producer.py projection).  Returns a
    list of findings; empty means the staged half of the catalog is exact.
    """
    findings: list[str] = []
    media_rows = [
        p for p in producers if p.get("artifact_kind") in _ARTIFACT_KINDS
    ]
    by_target = {p["board_target"]: p for p in media_rows}
    staged = [
        e for e in document.get("rails", []) if e.get("posture") == "staged"
    ]
    for entry in staged:
        target = entry["board_targets"][0]
        producer = by_target.get(target)
        if producer is None:
            findings.append(
                f"staged rail {target} has no native-sd/sd-payload producer row"
            )
            continue
        if entry.get("release_producer") != target:
            findings.append(f"staged rail {target} names the wrong producer")
        if entry.get("artifact_kind") != producer["artifact_kind"]:
            findings.append(f"staged rail {target} artifact_kind drifted")
        if entry.get("artifact_filename") != producer["artifact_filename"]:
            findings.append(
                f"staged rail {target} filename drifted: catalog "
                f"{entry.get('artifact_filename')!r} vs producer "
                f"{producer['artifact_filename']!r}"
            )
    catalog_targets = {e["board_targets"][0] for e in staged}
    for target in sorted(by_target):
        if target not in catalog_targets:
            findings.append(
                f"published {by_target[target]['artifact_kind']} rail {target} "
                "is absent from the recovery catalog (E4 parity pin)"
            )
    return findings


def verify_recovery_media_index(
    document: dict, producers: Optional[list[dict]] = None
) -> dict:
    """Fail-closed validation of a catalog document. Returns the summary."""
    if not isinstance(document, dict) or document.get("profile") != INDEX_PROFILE:
        raise RecoveryMediaCatalogError(
            f"catalog profile must be {INDEX_PROFILE}"
        )
    if set(document) - {"profile", "rails", "summary", "source_commit"} or not {
        "profile", "rails", "summary"
    } <= set(document):
        raise RecoveryMediaCatalogError(
            "catalog document keys must be profile/rails/summary plus the "
            "optional source_commit (got "
            f"{sorted(document)})"
        )
    commit = document.get("source_commit")
    if commit is not None and not (
        isinstance(commit, str) and len(commit) == 40
        and all(c in "0123456789abcdef" for c in commit)
    ):
        raise RecoveryMediaCatalogError(
            "source_commit must be a 40-hex git commit id"
        )
    rails = document["rails"]
    if not isinstance(rails, list) or not rails or len(rails) > MAX_ENTRIES:
        raise RecoveryMediaCatalogError(
            f"catalog must carry 1..{MAX_ENTRIES} rails"
        )
    seen_media: set[tuple[str, str]] = set()
    for entry in rails:
        if not isinstance(entry, dict):
            raise RecoveryMediaCatalogError("catalog rail must be an object")
        keys = set(entry)
        required_ok = keys >= set(_ENTRY_REQUIRED)
        allowed = set(_ENTRY_REQUIRED) | set(_ENTRY_OPTIONAL)
        if not required_ok or not keys <= allowed:
            raise RecoveryMediaCatalogError(
                "catalog rail keys must cover the required set and stay in "
                f"the allowed set (got {sorted(keys)})"
            )
        targets = entry["board_targets"]
        if (
            not isinstance(targets, list)
            or not targets
            or len(targets) > MAX_TARGETS_PER_ENTRY
            or not all(isinstance(t, str) and t for t in targets)
            or len(set(targets)) != len(targets)
        ):
            raise RecoveryMediaCatalogError(
                "board_targets must be a non-empty, unique, bounded str list"
            )
        if entry["family"] not in FAMILIES:
            raise RecoveryMediaCatalogError(
                f"unknown family {entry['family']!r}"
            )
        if entry["media_kind"] not in MEDIA_KINDS:
            raise RecoveryMediaCatalogError(
                f"unknown media_kind {entry['media_kind']!r}"
            )
        if entry["posture"] not in POSTURES:
            raise RecoveryMediaCatalogError(
                f"unknown posture {entry['posture']!r}"
            )
        if entry["posture"] != "refused" and entry.get("source_law") not in SOURCE_LAWS:
            raise RecoveryMediaCatalogError(
                f"rail {targets[0]}: source_law required and closed"
            )
        roles = entry["roles"]
        if (
            not isinstance(roles, list)
            or not roles
            or not set(roles) <= set(ROLES)
        ):
            raise RecoveryMediaCatalogError(
                f"rail {targets[0]}: roles must be a non-empty subset of the vocabulary"
            )
        note = entry["note"]
        if not isinstance(note, str) or not note or len(note) > 400:
            raise RecoveryMediaCatalogError(
                f"rail {targets[0]}: note required, <=400 chars"
            )
        for target in targets:
            key = (target, entry["media_kind"])
            if key in seen_media:
                raise RecoveryMediaCatalogError(
                    f"duplicate catalog key {key}"
                )
            seen_media.add(key)
        posture = entry["posture"]
        if posture == "staged":
            if entry.get("source_law") != "dcent_native":
                raise RecoveryMediaCatalogError(
                    f"staged rail {targets[0]}: staged media must be "
                    "dcent_native bytes — vendor donors are never published"
                )
            for field in ("release_producer", "artifact_kind", "artifact_filename"):
                if not entry.get(field):
                    raise RecoveryMediaCatalogError(
                        f"staged rail {targets[0]}: {field} required"
                    )
            if entry.get("artifact_kind") not in _ARTIFACT_KINDS:
                raise RecoveryMediaCatalogError(
                    f"staged rail {targets[0]}: artifact_kind must be a "
                    "published-media kind"
                )
            if not {"rescue", "trial_boot"} & set(roles):
                raise RecoveryMediaCatalogError(
                    f"staged rail {targets[0]}: staged media must claim rescue "
                    "or trial_boot"
                )
        if posture == "local_emission_only" and entry.get("artifact_filename"):
            raise RecoveryMediaCatalogError(
                f"local_emission_only rail {targets[0]} must not carry a "
                "release artifact filename — donor bytes are never published"
            )
        if posture == "operator_composed" and not entry.get("procedure"):
            raise RecoveryMediaCatalogError(
                f"operator_composed rail {targets[0]}: procedure required"
            )
        if posture == "refused":
            if entry["media_kind"] != "family_refusal":
                raise RecoveryMediaCatalogError(
                    f"refused rail {targets[0]}: media_kind must be family_refusal"
                )
            if not entry.get("reason"):
                raise RecoveryMediaCatalogError(
                    f"refused rail {targets[0]}: reason required"
                )
    if rails != _sorted_entries(tuple(rails)):
        raise RecoveryMediaCatalogError(
            "catalog rails must be sorted by (family, media_kind, first target)"
        )
    if producers is not None:
        findings = cross_check_producers(document, producers)
        if findings:
            raise RecoveryMediaCatalogError(
                "staged/producer drift: " + "; ".join(findings)
            )
    if document["summary"] != _summary_for(list(rails)):
        raise RecoveryMediaCatalogError(
            "catalog summary drifted from the rails it summarizes — the "
            "signed block must recompute exactly"
        )
    return document["summary"]
