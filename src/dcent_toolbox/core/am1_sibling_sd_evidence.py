# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed, host-only AM1 S11/S15/T15 SD evidence preflight.

The native S9 SD builder is proven only with the S9 boot chain.  A Zynq
``BOOT.BIN`` contains board-specific FSBL (including DDR/pinmux setup), an
FPGA bitstream, and U-Boot; matching the broad Zynq family is therefore not a
safe reason to reuse it on a sibling miner.

Held evidence currently proves more than the original gap signpost recorded,
but still less than a builder needs:

* the first-party S11 maintenance guide explicitly shows two control-board
  types, Xilinx 7010 and Xilinx 7007;
* the first-party S15 guide shows a ``Ctrl_C43`` PCB, labels its TF-card socket,
  and its schematic names the CPU as ``XC7Z007SCLG225``;
* held S11 userspace binaries exercise a Zynq-7010/AXI path, but userspace is
  not an FSBL, DTB, bitstream, U-Boot, or recovery image;
* held, signed stock updates pin two S11 boot containers and a shared S15/T15
  boot container. Their embedded U-Boot environments prove the SD filenames
  and load addresses, while their update scripts prove controller-specific NAND
  layouts. They are web/NAND updates, not native SD recovery bundles;
* no held source proves the physical SD boot selector for any of these boards.
  The 7007 S11 update omits its kernel, while S15/T15 omit their resident DTB.

This module turns a prospective *local* evidence bundle into a typed inventory.
It verifies paths, sizes, SHA-256 values, and basic container magic without
extracting or executing anything.  It never builds an image, contacts a miner,
uses the network, invokes a subprocess, writes a block device, or authorizes a
NAND/eMMC operation.  A structurally complete bundle may be admitted to the
separate Experimental regular-file image builder, but remains an untrusted
candidate until its model/control-board provenance and boot-container
partitions are independently pinned from held evidence.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
from typing import Any, Optional

__all__ = [
    "AM1_SIBLING_ARTIFACT_FILENAMES",
    "AM1_SIBLING_TARGETS",
    "Am1ArtifactInventory",
    "Am1EvidenceLedgerEntry",
    "Am1ProofFacet",
    "Am1SiblingEvidenceError",
    "Am1SiblingSdAnalysis",
    "analyze_am1_sibling_sd_bundle",
]


MANIFEST_NAME = "am1-sd-evidence.json"
MANIFEST_SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 256 * 1024
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
MAX_BUNDLE_FILES = 64
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

AM1_SIBLING_ARTIFACT_FILENAMES: dict[str, str] = {
    "boot_container": "BOOT.BIN",
    "boot_environment": "uEnv.txt",
    "fpga_bitstream": "system.bit",
    "kernel": "uImage",
    "device_tree": "devicetree.dtb",
    "rootfs": "uramdisk.image.gz",
}
_BOOT_COMPONENTS = frozenset({"fsbl", "fpga_bitstream", "u-boot"})
_SOURCE_KINDS = frozenset(
    {
        "model_specific_vendor_recovery",
        "model_specific_forensic_capture",
        "model_specific_sdk_build",
    }
)


@dataclass(frozen=True)
class _TargetEvidence:
    target: str
    known_control_boards: tuple[str, ...]
    held_evidence: tuple[str, ...]
    target_specific_gaps: tuple[str, ...]
    evidence_ledger: tuple["Am1EvidenceLedgerEntry", ...]
    proof_facets: tuple["Am1ProofFacet", ...]


@dataclass(frozen=True)
class Am1EvidenceLedgerEntry:
    """One bounded claim traced to exact held bytes or first-party imagery."""

    facet: str
    state: str
    confidence: str
    source: str
    sha256: str
    observation: str
    claim_limit: str


@dataclass(frozen=True)
class Am1ProofFacet:
    """Typed install-evidence facet; only ``proven`` facets may be composed."""

    facet: str
    state: str
    evidence: str


_LEGACY_BITMAIN_ROOT_EVIDENCE = Am1EvidenceLedgerEntry(
    "signature_root_key",
    "proven",
    "high",
    "research/extractions/_re_walk/antminer-stock/s9i/"
    "sd-recovery-stock/bin/angstrom_rootfs.jffs2.out/ubi/1111531575/"
    "rootfs/etc/bitmain-pub.pem",
    "a5dc40a2a342dad847e616ba4f823cea388a87a6b1ee75c907cb050f7b29eb63",
    "The held legacy Bitmain RSA public key validates cert.pem.sig in all three "
    "target stock packages; the same key hash appears across independent held "
    "S9/S9D/T9+/L3 stock-derived extractions.",
    "Establishes held-chain cryptographic consistency, not current HTTPS "
    "download provenance or a removable-media route.",
)


AM1_SIBLING_TARGETS: dict[str, _TargetEvidence] = {
    "am1-s11": _TargetEvidence(
        target="am1-s11",
        known_control_boards=("xilinx-7010", "xilinx-7007"),
        held_evidence=(
            "First-party S11 Maintenance Guide states that S11 has distinct "
            "Xilinx 7010 and Xilinx 7007 control boards.",
            "The held signed S11 V2.1.25 stock update carries separate 7010 and "
            "7007 BOOT.bin/DTB payloads and selects them from /usr/bin/ctrl_bd.",
            "Both BOOT.bin files contain exact SD U-Boot commands, filenames, "
            "and load addresses. The package remains a NAND/web update and the "
            "first-party guide documents factory reset, not an SD selector.",
        ),
        target_specific_gaps=(
            "Select the exact S11 control-board variant; a model-only S11 image "
            "cannot safely cover both Xilinx 7010 and Xilinx 7007.",
            "Prove the physical S11 SD boot-mode selector separately for each "
            "7010 and 7007 PCB; the guide only proves board identity/reset.",
            "Pin a controller-bound 7007 kernel; its stock update deliberately "
            "preserves the resident uImage.",
        ),
        evidence_ledger=(
            _LEGACY_BITMAIN_ROOT_EVIDENCE,
            Am1EvidenceLedgerEntry(
                "controller_identity",
                "proven",
                "high",
                "research/extractions/maintenance-guides/misc/S11Maintenance Guide.pdf#page=14",
                "36f3fd2650468a107944251ccc9a7eff56a29f89ff6e6d290524146940104cb2",
                "First-party page labels separate Xilinx7010 and Xilinx7007 control panels; the 7010 photo visibly includes a card socket.",
                "Does not label a boot-mode jumper or prove the 7007 socket/selector.",
            ),
            Am1EvidenceLedgerEntry(
                "vendor_update_envelope",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S11-all-user-201908011639-sig.tar.gz",
                "fe790584647df7bf9efef878b4f473a69f6651c55364f44eb94e7d4f1338677e",
                "V2.1.25 signed envelope; fw.tar.gz signature verifies against cert.pem and the certificate signature verifies against the held legacy Bitmain root key.",
                "Authenticates the held update chain; it is not an SD recovery image or boot witness.",
            ),
            Am1EvidenceLedgerEntry(
                "boot_container_7007",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S11-all-user-201908011639-sig.tar.gz!fw.tar.gz!7007/BOOT.bin",
                "e7353cb4a4b06434f3fc36b203fb0c794c54dc70491d319c23b0df3bfdaab222",
                "2,752,048-byte plaintext Zynq image; image headers name Zynq7000_BTC.elf, bm_btccv_fpga.bit, and u-boot.elf.",
                "The name is not a physical boot-selector description and the update omits the 7007 kernel.",
            ),
            Am1EvidenceLedgerEntry(
                "boot_container_7010",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S11-all-user-201908011639-sig.tar.gz!fw.tar.gz!xilinx/BOOT.bin",
                "112dce2e35662fb7423f711b216f3ed23d603a5de6bb633d755517c5e072bf38",
                "2,559,872-byte plaintext Zynq image; image headers name Zynq7010_BTC.elf, bm_btccv_fpga.bit, and u-boot.elf.",
                "Pins controller boot components, not the board's physical SD selection procedure.",
            ),
            Am1EvidenceLedgerEntry(
                "device_tree_7007",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S11-all-user-201908011639-sig.tar.gz!fw.tar.gz!7007/devicetree.dtb",
                "10a0199be8a638c4bf319a623362a89b6bee38f732ab00204df499a2f25ad2ea",
                "7,650-byte model/controller-selected DTB retained beside the 7007 boot container.",
                "Does not identify a compatible 7007 kernel or physical selector.",
            ),
            Am1EvidenceLedgerEntry(
                "rootfs_7007",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S11-all-user-201908011639-sig.tar.gz!fw.tar.gz!7007/uramdisk.image.gz",
                "8023ccd8ef718265aa711a86cd5b8178ffd15ca4bec014852dd9d3614787b06b",
                "17,651,869-byte model/controller-selected stock ramdisk.",
                "A stock userspace payload is not a DCENT_OS image or kernel-compatibility proof.",
            ),
            Am1EvidenceLedgerEntry(
                "device_tree_7010",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S11-all-user-201908011639-sig.tar.gz!fw.tar.gz!xilinx/devicetree.dtb",
                "3db62e20dc6d3a5685f9a5027c60a503dd87dc2d263282608cd4155ebca8b956",
                "7,631-byte model/controller-selected DTB retained beside the 7010 boot container.",
                "Pins the stock 7010 DTB bytes, not an external-media selector or boot witness.",
            ),
            Am1EvidenceLedgerEntry(
                "kernel_7010",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S11-all-user-201908011639-sig.tar.gz!fw.tar.gz!xilinx/uImage",
                "5c40205477e1c7e8925d2deb65bd1a8888d5cd3d21448d2433bf5fdbbf1295a1",
                "3,799,480-byte model/controller-selected stock uImage.",
                "Pins stock kernel bytes, not DCENT_OS ABI compatibility or the physical selector.",
            ),
            Am1EvidenceLedgerEntry(
                "sd_load_contract",
                "proven",
                "high",
                "S11 BOOT.bin embedded U-Boot environment",
                "",
                "Both variants name BOOT.bin, uEnv.txt, uImage, devicetree.dtb and uramdisk.image.gz and load kernel/DTB/ramdisk at 0x02000000/0x03000000/0x04000000.",
                "A compiled SD command proves loader semantics, not that a documented strap selects it.",
            ),
            Am1EvidenceLedgerEntry(
                "nand_update_map",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S11-all-user-201908011639-sig.tar.gz!fw.tar.gz!runme.sh",
                "7c91d5e861c9b21f18fc2796be29dde7c3aa7dee939875c067955f4f544b6113",
                "XILINX writes BOOT@0, DTB@0x1020000, kernel@0x1100000 and UBI rootfs; 7007 writes BOOT@0, DTB@0x1a00000, kernel@0x2000000 and ramdisk to mtd1/mtd4.",
                "This is destructive NAND evidence only and grants no write authority.",
            ),
        ),
        proof_facets=(
            Am1ProofFacet("control_board_identity", "proven", "two first-party variants"),
            Am1ProofFacet("vendor_update_integrity", "proven", "held RSA/SHA256 chain"),
            Am1ProofFacet("boot_container", "proven", "controller-specific 7010 and 7007 bytes"),
            Am1ProofFacet("sd_load_contract", "proven", "embedded U-Boot environment"),
            Am1ProofFacet("physical_sd_selector", "missing", "no held jumper/strap procedure"),
            Am1ProofFacet("complete_sd_payload", "partial", "7007 stock kernel absent"),
            Am1ProofFacet("boot_witness", "missing", "no retained S11 SD boot capture"),
        ),
    ),
    "am1-s15": _TargetEvidence(
        target="am1-s15",
        known_control_boards=("ctrl-c43",),
        held_evidence=(
            "First-party S15 Maintenance Guide page 12 labels PCB Ctrl_C43 and "
            "its TF-card socket; page 13 names the CPU XC7Z007SCLG225.",
            "The held signed S15 update pins BOOT.bin, uImage, and ramdisk, and "
            "BOOT.bin contains the exact SD load contract.",
            "The update preserves the resident DTB and the guide does not label "
            "a physical SD boot selector.",
        ),
        target_specific_gaps=(
            "Obtain and independently pin the resident S15 Ctrl_C43 DTB; the "
            "stock update deliberately omits it.",
            "Prove the physical S15 SD boot-mode selector; a labeled TF socket "
            "and compiled U-Boot SD command do not identify the strap procedure.",
        ),
        evidence_ledger=(
            _LEGACY_BITMAIN_ROOT_EVIDENCE,
            Am1EvidenceLedgerEntry(
                "controller_identity",
                "proven",
                "high",
                "research/extractions/maintenance-guides/misc/S15 Maintenance Guide.pdf#page=12-13",
                "4496807c14291da95bdc4ba399097f8a3d5f1c15d0cab882dcd57c10e5e2ab27",
                "First-party component photo labels Model Ctrl_C43 and TF socket; schematic labels XC7Z007SCLG225.",
                "Does not label a boot-mode selector or establish T15 physical-board equivalence.",
            ),
            Am1EvidenceLedgerEntry(
                "vendor_update_envelope",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S15-user-OM-201912131535-sig_4864.tar.gz",
                "68a1ba8f3597b6775c2d226482e72bcc8095358020cd3bb2c07a8eec886f5e71",
                "1.92992.0.14 signed envelope with a verifiable held certificate/payload chain.",
                "Web/NAND update only; no native SD recovery or boot witness.",
            ),
            Am1EvidenceLedgerEntry(
                "boot_container",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S15-user-OM-201912131535-sig_4864.tar.gz!fw.tar.gz!BOOT.bin",
                "e6b85d66e226856203588794afb56da458716129852848c2c6069cb0ba84ab32",
                "2,735,664-byte plaintext Zynq image; headers name bm1391_bsp.elf, bm_btccv_fpga.bit, u-boot.elf.",
                "Does not supply the resident DTB or physical selector.",
            ),
            Am1EvidenceLedgerEntry(
                "kernel",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S15-user-OM-201912131535-sig_4864.tar.gz!fw.tar.gz!uImage",
                "85f7da5f8205a684acb057ce7268d2e395bc4f39e5ae4c088bbf4ede1fcb638f",
                "4,006,832-byte uImage, byte-identical to T15 and held S17-family recovery kernels.",
                "Cross-family equality does not identify S15's resident DTB.",
            ),
            Am1EvidenceLedgerEntry(
                "rootfs",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S15-user-OM-201912131535-sig_4864.tar.gz!fw.tar.gz!uramdisk.image.gz",
                "04572993000af9bd2257bb03f6cad72cc7e341b9ea7614d9a25506b58d0f72cd",
                "20,726,557-byte model-bound stock ramdisk.",
                "A stock userspace payload is not a DCENT_OS image or DTB proof.",
            ),
            Am1EvidenceLedgerEntry(
                "nand_update_map",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-S15-user-OM-201912131535-sig_4864.tar.gz!fw.tar.gz!runme.sh",
                "755088b87278c328798b9180266ae1128dece8ca863cd621c1dc5fedaa010c59",
                "Writes BOOT@0, optional DTB@0x1a00000, kernel@0x2000000, and ramdisk to mtd1/mtd4.",
                "The package omits the DTB; destructive NAND evidence grants no write authority.",
            ),
            Am1EvidenceLedgerEntry(
                "sd_load_contract",
                "proven",
                "high",
                "S15 BOOT.bin embedded U-Boot environment",
                "",
                "Names uEnv.txt/uImage/devicetree.dtb/uramdisk.image.gz; loads at 0x02000000/0x03000000/0x04000000; also includes nandboot_sd.",
                "No held artifact completes the devicetree facet.",
            ),
        ),
        proof_facets=(
            Am1ProofFacet("control_board_identity", "proven", "Ctrl_C43 / XC7Z007SCLG225"),
            Am1ProofFacet("vendor_update_integrity", "proven", "held RSA/SHA256 chain"),
            Am1ProofFacet("boot_container", "proven", "model-bound stock BOOT.bin"),
            Am1ProofFacet("sd_load_contract", "proven", "embedded U-Boot environment"),
            Am1ProofFacet("device_tree", "missing", "stock update preserves resident DTB"),
            Am1ProofFacet("physical_sd_selector", "missing", "TF socket only"),
            Am1ProofFacet("boot_witness", "missing", "no retained S15 SD boot capture"),
        ),
    ),
    "am1-t15": _TargetEvidence(
        target="am1-t15",
        known_control_boards=(),
        held_evidence=(
            "The held signed T15 update pins a model-bound ramdisk and shares "
            "BOOT.bin/uImage byte-for-byte with S15.",
            "No first-party T15 PCB identity, resident DTB, physical SD selector, "
            "or native SD recovery bundle is held.",
        ),
        target_specific_gaps=(
            "Identify every T15 control-board PCB and CPU/SoC variant.",
            "Obtain and independently pin the resident T15 DTB.",
            "Prove the T15 PCB identity and physical SD boot-mode selector; "
            "shared S15 software cannot prove physical carrier equivalence.",
        ),
        evidence_ledger=(
            _LEGACY_BITMAIN_ROOT_EVIDENCE,
            Am1EvidenceLedgerEntry(
                "vendor_update_envelope",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-T15-user-OM-201912131546-sig_4867.tar.gz",
                "7bd2c1105267be53545ffe5a87e75a6049524caab34cb4af8f14700e79eff7b4",
                "1.92992.0.13 signed envelope with a verifiable held certificate/payload chain.",
                "Web/NAND update only; not physical-board or SD-recovery proof.",
            ),
            Am1EvidenceLedgerEntry(
                "boot_container",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-T15-user-OM-201912131546-sig_4867.tar.gz!fw.tar.gz!BOOT.bin",
                "e6b85d66e226856203588794afb56da458716129852848c2c6069cb0ba84ab32",
                "BOOT.bin is byte-identical to S15 and contains the exact U-Boot SD load contract.",
                "Software equality does not prove the T15 PCB or boot strap.",
            ),
            Am1EvidenceLedgerEntry(
                "kernel",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-T15-user-OM-201912131546-sig_4867.tar.gz!fw.tar.gz!uImage",
                "85f7da5f8205a684acb057ce7268d2e395bc4f39e5ae4c088bbf4ede1fcb638f",
                "uImage is byte-identical to S15 and held S17-family recovery kernels.",
                "The T15 update omits its resident DTB.",
            ),
            Am1EvidenceLedgerEntry(
                "rootfs",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-T15-user-OM-201912131546-sig_4867.tar.gz!fw.tar.gz!uramdisk.image.gz",
                "e3f6d7c1cf6ab59c43762906debc13b164d2d2bf3aa1d6e193eb53aa848bde37",
                "19,450,524-byte model-bound stock ramdisk.",
                "A stock userspace payload is not a DCENT_OS or boot-selector proof.",
            ),
            Am1EvidenceLedgerEntry(
                "nand_update_map",
                "proven",
                "high",
                "Latest Bitmain FW/Antminer-T15-user-OM-201912131546-sig_4867.tar.gz!fw.tar.gz!runme.sh",
                "755088b87278c328798b9180266ae1128dece8ca863cd621c1dc5fedaa010c59",
                "Byte-identical to S15: writes BOOT@0, optional DTB@0x1a00000, kernel@0x2000000, and ramdisk to mtd1/mtd4.",
                "Shared updater logic does not prove PCB equivalence; it grants no write authority.",
            ),
        ),
        proof_facets=(
            Am1ProofFacet("control_board_identity", "missing", "shared S15 bytes are insufficient"),
            Am1ProofFacet("vendor_update_integrity", "proven", "held RSA/SHA256 chain"),
            Am1ProofFacet(
                "boot_container", "partial", "model-bound but carrier identity unresolved"
            ),
            Am1ProofFacet("sd_load_contract", "proven", "embedded U-Boot environment"),
            Am1ProofFacet("device_tree", "missing", "stock update preserves resident DTB"),
            Am1ProofFacet("physical_sd_selector", "missing", "no first-party T15 board procedure"),
            Am1ProofFacet("boot_witness", "missing", "no retained T15 SD boot capture"),
        ),
    ),
}


class Am1SiblingEvidenceError(ValueError):
    """Raised when an evidence bundle is unsafe, ambiguous, or malformed."""


@dataclass(frozen=True)
class Am1ArtifactInventory:
    role: str
    path: str
    expected_sha256: str
    actual_sha256: str
    expected_bytes: int
    actual_bytes: int
    integrity_state: str
    format_state: str


@dataclass(frozen=True)
class Am1SiblingSdAnalysis:
    board_target: str
    control_board_id: str
    soc_model: str
    state: str
    manifest_state: str
    known_control_boards: tuple[str, ...]
    held_evidence: tuple[str, ...]
    evidence_ledger: tuple[Am1EvidenceLedgerEntry, ...]
    proof_facets: tuple[Am1ProofFacet, ...]
    observed_files: tuple[str, ...]
    ignored_files: tuple[str, ...]
    artifacts: tuple[Am1ArtifactInventory, ...]
    missing_evidence: tuple[str, ...]
    blockers: tuple[str, ...]
    bundle_candidate_complete: bool
    builder_authorized: bool = False
    block_device_write_authorized: bool = False
    persistent_storage_write_authorized: bool = False
    execution_state: str = "not_started"
    device_contact: str = "none"
    network_contact: str = "none"
    proof_scope: str = "local-am1-sibling-evidence-preflight-only"

    def to_dict(self) -> dict:
        return asdict(self)


def _clean_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise Am1SiblingEvidenceError(f"{label} must be a non-empty string")
    return value.strip()


def _clean_sha256(value: Any, label: str) -> str:
    text = _clean_text(value, label).lower()
    if not _SHA256_RE.fullmatch(text):
        raise Am1SiblingEvidenceError(f"{label} must be 64 lowercase hex characters")
    return text


def _safe_relative_path(value: Any, label: str) -> str:
    text = _clean_text(value, label)
    if "\\" in text:
        raise Am1SiblingEvidenceError(f"{label} must use portable '/' separators")
    pure = PurePosixPath(text)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        raise Am1SiblingEvidenceError(f"{label} is not a safe relative path")
    return pure.as_posix()


def _read_manifest(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise Am1SiblingEvidenceError(f"{MANIFEST_NAME} must be a regular non-symlink file")
    try:
        size = path.stat().st_size
        if size > MAX_MANIFEST_BYTES:
            raise Am1SiblingEvidenceError(
                f"{MANIFEST_NAME} exceeds {MAX_MANIFEST_BYTES} byte safety limit"
            )
        with path.open("rb") as handle:
            raw = handle.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise Am1SiblingEvidenceError(
                f"{MANIFEST_NAME} exceeds {MAX_MANIFEST_BYTES} byte safety limit"
            )
        value = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Am1SiblingEvidenceError(f"cannot read {MANIFEST_NAME}: {exc}") from exc
    if not isinstance(value, dict):
        raise Am1SiblingEvidenceError(f"{MANIFEST_NAME} root must be an object")
    return value


def _inventory(root: Path) -> tuple[str, ...]:
    found: list[str] = []
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in directories:
            candidate = current_path / name
            if candidate.is_symlink():
                relative = candidate.relative_to(root).as_posix()
                raise Am1SiblingEvidenceError(
                    f"bundle directory symlink is not allowed: {relative}"
                )
        for name in files:
            candidate = current_path / name
            relative = candidate.relative_to(root).as_posix()
            if candidate.is_symlink() or not candidate.is_file():
                raise Am1SiblingEvidenceError(
                    f"bundle member must be a regular non-symlink file: {relative}"
                )
            found.append(relative)
            if len(found) > MAX_BUNDLE_FILES:
                raise Am1SiblingEvidenceError(f"bundle contains more than {MAX_BUNDLE_FILES} files")
    return tuple(sorted(found))


def _hash_file(path: Path) -> tuple[str, int]:
    try:
        size = path.stat().st_size
        if size > MAX_ARTIFACT_BYTES:
            raise Am1SiblingEvidenceError(
                f"artifact {path.name} exceeds {MAX_ARTIFACT_BYTES} byte safety limit"
            )
        digest = hashlib.sha256()
        read_bytes = 0
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                read_bytes += len(chunk)
                if read_bytes > MAX_ARTIFACT_BYTES:
                    raise Am1SiblingEvidenceError(
                        f"artifact {path.name} exceeds safety limit while reading"
                    )
                digest.update(chunk)
    except OSError as exc:
        raise Am1SiblingEvidenceError(f"cannot read artifact {path.name}: {exc}") from exc
    return digest.hexdigest(), read_bytes


def _format_state(role: str, path: Path) -> str:
    try:
        with path.open("rb") as handle:
            header = handle.read(64 * 1024)
    except OSError as exc:
        raise Am1SiblingEvidenceError(f"cannot inspect artifact {path.name}: {exc}") from exc

    if role == "boot_container":
        if len(header) < 40:
            return "invalid-truncated-zynq-boot-header"
        if header[0x20:0x24] != b"\x66\x55\x99\xaa":
            return "invalid-zynq-width-detection-word"
        if header[0x24:0x28] != b"XNLX":
            return "invalid-zynq-image-identifier"
        return "valid-zynq-boot-header"
    if role == "device_tree":
        return "valid-fdt-magic" if header[:4] == b"\xd0\x0d\xfe\xed" else "invalid-fdt-magic"
    if role == "kernel":
        return "valid-uimage-magic" if header[:4] == b"\x27\x05\x19\x56" else "invalid-uimage-magic"
    if role == "rootfs":
        if header[:4] == b"\x27\x05\x19\x56":
            return "valid-uimage-magic"
        if header[:2] == b"\x1f\x8b":
            return "valid-gzip-magic"
        return "invalid-rootfs-container-magic"
    if role == "boot_environment":
        if not header or b"\x00" in header:
            return "invalid-boot-environment-text"
        try:
            text = header.decode("utf-8")
        except UnicodeDecodeError:
            return "invalid-boot-environment-text"
        return (
            "valid-boot-environment-text"
            if "boot" in text.lower()
            else "invalid-boot-environment-text"
        )
    if role == "fpga_bitstream":
        if len(header) < 64 or not any(header):
            return "invalid-empty-or-truncated-bitstream"
        # The raw bitstream is opaque here. Its SHA is inventoried, but only
        # independent model/controller provenance can establish compatibility.
        return "opaque-nonempty-bitstream"
    return "unsupported-artifact-role"


def _base_result(
    profile: _TargetEvidence,
    *,
    control_board_id: str,
    state: str,
    manifest_state: str,
    observed_files: tuple[str, ...] = (),
    ignored_files: tuple[str, ...] = (),
    artifacts: tuple[Am1ArtifactInventory, ...] = (),
    soc_model: str = "",
    extra_missing: tuple[str, ...] = (),
    extra_blockers: tuple[str, ...] = (),
    bundle_candidate_complete: bool = False,
    builder_authorized: bool = False,
) -> Am1SiblingSdAnalysis:
    missing = tuple(profile.target_specific_gaps) + extra_missing
    blockers = (
        "No target has both a complete controller-bound SD payload and a "
        "first-party physical selector procedure, so held stock hashes cannot "
        "authorize media writing or operator boot.",
        "For a prospective bundle, BOOT.BIN family magic alone does not prove "
        "its FSBL DDR/pinmux, FPGA bitstream, or U-Boot partitions match this "
        "exact control board.",
    ) + extra_blockers
    return Am1SiblingSdAnalysis(
        board_target=profile.target,
        control_board_id=control_board_id,
        soc_model=soc_model,
        state=state,
        manifest_state=manifest_state,
        known_control_boards=profile.known_control_boards,
        held_evidence=profile.held_evidence,
        evidence_ledger=profile.evidence_ledger,
        proof_facets=profile.proof_facets,
        observed_files=observed_files,
        ignored_files=ignored_files,
        artifacts=artifacts,
        missing_evidence=missing,
        blockers=blockers,
        bundle_candidate_complete=bundle_candidate_complete,
        builder_authorized=builder_authorized,
    )


def analyze_am1_sibling_sd_bundle(
    board_target: str,
    bundle_dir: Optional[Path] = None,
    *,
    control_board_id: str = "",
) -> Am1SiblingSdAnalysis:
    """Inventory a prospective S11/S15/T15 native SD bundle, without writes.

    ``bundle_dir=None`` returns the held-corpus gap for the target. A supplied
    directory must contain :data:`MANIFEST_NAME`; only local regular files are
    read. A complete result authorizes only the separate Experimental host
    artifact builder, never removable-media writing or install authority.
    """

    target = (board_target or "").strip().lower()
    profile = AM1_SIBLING_TARGETS.get(target)
    if profile is None:
        supported = ", ".join(sorted(AM1_SIBLING_TARGETS))
        raise Am1SiblingEvidenceError(
            f"unsupported AM1 sibling target {target!r}; expected one of: {supported}"
        )
    requested_control = (control_board_id or "").strip().lower()
    if bundle_dir is None:
        extra_missing: tuple[str, ...] = ()
        if not requested_control:
            extra_missing = ("Record the exact control_board_id before selecting artifacts.",)
        elif profile.known_control_boards and requested_control not in profile.known_control_boards:
            extra_missing = (
                f"Independently bind unrecognized control board {requested_control!r} "
                f"to {target}; held identities are {profile.known_control_boards!r}.",
            )
        return _base_result(
            profile,
            control_board_id=requested_control,
            state="held-corpus-evidence-gap",
            manifest_state="not-supplied",
            extra_missing=extra_missing,
        )

    supplied_root = Path(bundle_dir)
    try:
        root = supplied_root.resolve(strict=True)
    except OSError as exc:
        raise Am1SiblingEvidenceError(f"cannot resolve bundle directory: {exc}") from exc
    if not root.is_dir():
        raise Am1SiblingEvidenceError("bundle path must be a directory")

    observed = _inventory(root)
    manifest_path = root / MANIFEST_NAME
    if MANIFEST_NAME not in observed:
        return _base_result(
            profile,
            control_board_id=requested_control,
            state="manifest-missing",
            manifest_state="missing",
            observed_files=observed,
            extra_missing=(f"Add a typed {MANIFEST_NAME} with artifact hashes and provenance.",),
        )

    manifest = _read_manifest(manifest_path)
    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise Am1SiblingEvidenceError(f"schema_version must equal {MANIFEST_SCHEMA_VERSION}")
    manifest_target = _clean_text(manifest.get("board_target"), "board_target").lower()
    if manifest_target != target:
        raise Am1SiblingEvidenceError(
            f"manifest board_target {manifest_target!r} does not match requested {target!r}"
        )
    manifest_control = _clean_text(manifest.get("control_board_id"), "control_board_id").lower()
    if requested_control and requested_control != manifest_control:
        raise Am1SiblingEvidenceError(
            "requested control_board_id does not match the evidence manifest"
        )
    soc_model = _clean_text(manifest.get("soc_model"), "soc_model")
    layout = _clean_text(manifest.get("layout"), "layout")
    if layout != "am1-split-fat-v1":
        raise Am1SiblingEvidenceError("layout must be 'am1-split-fat-v1'")

    components = manifest.get("boot_container_components")
    if not isinstance(components, list) or not all(isinstance(item, str) for item in components):
        raise Am1SiblingEvidenceError("boot_container_components must be a string array")
    if frozenset(components) != _BOOT_COMPONENTS or len(components) != len(_BOOT_COMPONENTS):
        raise Am1SiblingEvidenceError(
            "boot_container_components must contain exactly fsbl, fpga_bitstream, u-boot"
        )

    source = manifest.get("boot_source")
    if not isinstance(source, dict):
        raise Am1SiblingEvidenceError("boot_source must be an object")
    source_kind = _clean_text(source.get("kind"), "boot_source.kind")
    if source_kind not in _SOURCE_KINDS:
        raise Am1SiblingEvidenceError(
            f"boot_source.kind must be one of {tuple(sorted(_SOURCE_KINDS))!r}"
        )
    _clean_text(source.get("reference"), "boot_source.reference")
    _clean_sha256(source.get("sha256"), "boot_source.sha256")

    selector = manifest.get("sd_boot_selector")
    if not isinstance(selector, dict):
        raise Am1SiblingEvidenceError("sd_boot_selector must be an object")
    _clean_text(selector.get("mechanism"), "sd_boot_selector.mechanism")
    _clean_text(selector.get("reference"), "sd_boot_selector.reference")

    declared = manifest.get("artifacts")
    if not isinstance(declared, dict):
        raise Am1SiblingEvidenceError("artifacts must be an object")
    if set(declared) != set(AM1_SIBLING_ARTIFACT_FILENAMES):
        raise Am1SiblingEvidenceError(
            "artifacts must contain exactly "
            f"{tuple(AM1_SIBLING_ARTIFACT_FILENAMES)!r}"
        )

    records: list[Am1ArtifactInventory] = []
    declared_paths: set[str] = set()
    missing: list[str] = []
    invalid: list[str] = []
    for role, required_filename in AM1_SIBLING_ARTIFACT_FILENAMES.items():
        item = declared[role]
        if not isinstance(item, dict):
            raise Am1SiblingEvidenceError(f"artifacts.{role} must be an object")
        relative = _safe_relative_path(item.get("path"), f"artifacts.{role}.path")
        if relative != required_filename:
            raise Am1SiblingEvidenceError(
                f"artifacts.{role}.path must be {required_filename!r} for {layout}"
            )
        if relative in declared_paths:
            raise Am1SiblingEvidenceError(f"duplicate artifact path: {relative}")
        declared_paths.add(relative)
        expected_hash = _clean_sha256(item.get("sha256"), f"artifacts.{role}.sha256")
        expected_bytes = item.get("size")
        if (
            not isinstance(expected_bytes, int)
            or isinstance(expected_bytes, bool)
            or expected_bytes <= 0
            or expected_bytes > MAX_ARTIFACT_BYTES
        ):
            raise Am1SiblingEvidenceError(
                f"artifacts.{role}.size must be between 1 and {MAX_ARTIFACT_BYTES}"
            )
        path = root / Path(relative)
        if relative not in observed:
            records.append(
                Am1ArtifactInventory(
                    role,
                    relative,
                    expected_hash,
                    "",
                    expected_bytes,
                    0,
                    "missing",
                    "not-inspected",
                )
            )
            missing.append(f"Missing declared {role} artifact {relative}.")
            continue
        actual_hash, actual_bytes = _hash_file(path)
        integrity_state = "verified"
        if actual_bytes != expected_bytes:
            integrity_state = "size-mismatch"
        elif actual_hash != expected_hash:
            integrity_state = "sha256-mismatch"
        format_state = _format_state(role, path)
        records.append(
            Am1ArtifactInventory(
                role,
                relative,
                expected_hash,
                actual_hash,
                expected_bytes,
                actual_bytes,
                integrity_state,
                format_state,
            )
        )
        if integrity_state != "verified":
            invalid.append(f"{relative} failed declared {integrity_state} validation.")
        if format_state.startswith("invalid") or format_state.startswith("unsupported"):
            invalid.append(f"{relative} has format state {format_state}.")

    ignored = tuple(
        item for item in observed if item not in declared_paths and item != MANIFEST_NAME
    )
    control_gap: tuple[str, ...] = ()
    if profile.known_control_boards and manifest_control not in profile.known_control_boards:
        control_gap = (
            f"Manifest control board {manifest_control!r} is not independently "
            f"bound to {target}; held identities are {profile.known_control_boards!r}.",
        )

    if missing:
        return _base_result(
            profile,
            control_board_id=manifest_control,
            soc_model=soc_model,
            state="artifact-incomplete",
            manifest_state="parsed",
            observed_files=observed,
            ignored_files=ignored,
            artifacts=tuple(records),
            extra_missing=control_gap + tuple(missing),
        )
    if invalid:
        return _base_result(
            profile,
            control_board_id=manifest_control,
            soc_model=soc_model,
            state="artifact-invalid",
            manifest_state="parsed",
            observed_files=observed,
            ignored_files=ignored,
            artifacts=tuple(records),
            extra_missing=control_gap + tuple(invalid),
        )

    provenance_gaps = control_gap + (
        "Independently pin the declared source and all artifact hashes to the "
        "exact miner/control-board variant (the manifest is self-asserted).",
        "Decompose or otherwise verify BOOT.BIN partitions and bind its FSBL "
        "DDR/pinmux plus both FPGA bitstreams to this controller.",
        "After an Experimental builder exists, hardware boot/readback is still "
        "required only to promote maturity beyond Experimental.",
    )
    return _base_result(
        profile,
        control_board_id=manifest_control,
        soc_model=soc_model,
        state="candidate-bundle-complete-untrusted",
        manifest_state="verified-local-declarations",
        observed_files=observed,
        ignored_files=ignored,
        artifacts=tuple(records),
        extra_missing=provenance_gaps,
        extra_blockers=(
            "The bundle is locally self-consistent but has no independent trust "
            "anchor; an emitted host image remains Experimental and cannot "
            "authorize removable-media writing or operator boot.",
        ),
        bundle_candidate_complete=True,
        builder_authorized=True,
    )
