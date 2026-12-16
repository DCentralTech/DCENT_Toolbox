# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, offline evidence inventory for A113D package targets.

This module records what the held corpus proves and, just as importantly, the
exact proof that is still missing.  It does not probe a miner, infer a PCB from
a marketing model, select a flash command, or grant persistent-write authority.

The rows cover both implemented and disputed native A113D targets so a caller
can distinguish "a host package target exists" from "this physical unit is
safe to install".  The latter is never granted here.  An unknown model is a
typed refusal instead of a best-effort family match.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from enum import Enum
import re
from typing import Optional

__all__ = [
    "AMLOGIC_PACKAGE_EVIDENCE",
    "AmlogicLockAssessment",
    "AmlogicPackageAssessment",
    "EvidenceClaim",
    "LockEvidenceStatus",
    "PackageEvidenceStatus",
    "assess_amlogic_lock_state",
    "assess_amlogic_package_model",
]


class PackageEvidenceStatus(str, Enum):
    """Held-evidence state for an exact model package target."""

    EXPERIMENTAL_PACKAGE_TARGET = "experimental_package_target"
    REFUSED_AMBIGUOUS_MODEL = "refused_ambiguous_model"
    REFUSED_ASIC_CONFLICT = "refused_asic_conflict"
    REFUSED_MISSING_PACKAGE_TARGET = "refused_missing_package_target"
    REFUSED_MISSING_RUNTIME = "refused_missing_runtime"
    REFUSED_MISSING_MODEL_RUNTIME = "refused_missing_model_runtime"
    REFUSED_WRONG_CONTROLLER_FAMILY = "refused_wrong_controller_family"
    REFUSED_UNKNOWN_MODEL = "refused_unknown_model"


class LockEvidenceStatus(str, Enum):
    """Recovery evidence ceiling for one exact stock-firmware epoch."""

    PRE_LOCK_NEEDS_UNIT_EVIDENCE = "pre_lock_needs_unit_evidence"
    USB_WINDOW_NEEDS_HANDLER_EVIDENCE = "usb_window_needs_handler_evidence"
    LATE_LOCK_REFUSED = "late_lock_refused"
    REFUSED_UNKNOWN_EPOCH = "refused_unknown_epoch"


@dataclass(frozen=True)
class EvidenceClaim:
    """One independently reviewable claim, including its evidentiary weight."""

    dimension: str
    value: str
    disposition: str
    refs: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "dimension": self.dimension,
            "value": self.value,
            "disposition": self.disposition,
            "refs": list(self.refs),
        }


@dataclass(frozen=True)
class AmlogicPackageAssessment:
    """A non-executing package-evidence decision for one exact model label."""

    model_id: str
    marketing_name: str
    status: PackageEvidenceStatus
    package_target: Optional[str]
    claims: tuple[EvidenceClaim, ...]
    blockers: tuple[str, ...]
    required_evidence: tuple[str, ...]
    package_build_authorized: bool = False
    install_authorized: bool = False
    persistent_update_authorized: bool = False
    pcb_inferred: bool = False
    device_contact: str = "none"
    destructive_execution: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "model_id": self.model_id,
            "marketing_name": self.marketing_name,
            "status": self.status.value,
            "package_target": self.package_target,
            "package_build_authorized": self.package_build_authorized,
            "install_authorized": self.install_authorized,
            "persistent_update_authorized": self.persistent_update_authorized,
            "pcb_inferred": self.pcb_inferred,
            "device_contact": self.device_contact,
            "destructive_execution": self.destructive_execution,
            "claims": [claim.to_dict() for claim in self.claims],
            "blockers": list(self.blockers),
            "required_evidence": list(self.required_evidence),
        }


@dataclass(frozen=True)
class AmlogicLockAssessment:
    """Non-executing guidance for a directly observed firmware date/epoch."""

    epoch: str
    status: LockEvidenceStatus
    generic_usb_recovery_authorized: bool
    blockers: tuple[str, ...]
    required_evidence: tuple[str, ...]
    install_authorized: bool = False
    persistent_update_authorized: bool = False
    device_contact: str = "none"
    destructive_execution: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "epoch": self.epoch,
            "status": self.status.value,
            "generic_usb_recovery_authorized": self.generic_usb_recovery_authorized,
            "install_authorized": self.install_authorized,
            "persistent_update_authorized": self.persistent_update_authorized,
            "device_contact": self.device_contact,
            "destructive_execution": self.destructive_execution,
            "blockers": list(self.blockers),
            "required_evidence": list(self.required_evidence),
        }


_S19_AML_RUNTIME = (
    "research/extractions/vnish-firmware/s19-88-aml-nand/rootfs/etc/fw-info",
    "research/extractions/vnish-firmware/s19-126-aml-nand/rootfs/etc/fw-info",
)
_S19_ASIC_BM1398 = (
    "research/vnish/VNISH_FIRMWARE_RE_AMLOGIC_EXTENDED.md:678",
    "research/vnish/VNISH_FIRMWARE_RE_AMLOGIC_EXTENDED.md:710",
)
_S19_ASIC_BM1362 = (
    "projects/dcentos/dcentrald/dcentrald-silicon-profiles/src/hashboard_catalog.rs:445",
    "projects/dcentos/dcentrald/dcentrald-silicon-profiles/src/hashboard_catalog.rs:451",
)
_S19_ASIC_BM1366 = (
    "research/profiles/MASTER_PROFILE_CATALOG.md:59",
    "research/profiles/MASTER_PROFILE_CATALOG.md:79",
)

_TARGET_REF = "projects/dcentos/scripts/build_amlogic_native_install.sh"
_S21XP_PACKAGE_REF = "projects/dcentos/br2_external_dcentos/board/amlogic/am3-s21xp/post-image.sh"
_X19XP_PACKAGE_REF = "projects/dcentos/br2_external_dcentos/board/amlogic/am3-s21/post-image.sh"
_T21_RECIPE_REF = "projects/dcentos/br2_external_dcentos/board/amlogic/am3-t21/post-image.sh"
_EPIC_UMCOS_BOUNDARY_REFS = (
    "the project docs:149",
    "internal development notes"
    "#sha256=e2dedc4d8a72e4fe9e8948bd76bfa190145ab386b831d6b89f6efa206807d71d",
)


def _implemented_target(
    model_id: str,
    marketing_name: str,
    package_target: str,
    asic: str,
    catalog_ref: str,
    runtime_ref: str,
) -> AmlogicPackageAssessment:
    """Describe a buildable target without turning it into install authority."""

    return AmlogicPackageAssessment(
        model_id=model_id,
        marketing_name=marketing_name,
        status=PackageEvidenceStatus.EXPERIMENTAL_PACKAGE_TARGET,
        package_target=package_target,
        claims=(
            EvidenceClaim(
                "model_runtime",
                f"Exact {marketing_name} fw-info declares an Amlogic NAND runtime",
                "exact",
                (runtime_ref,),
            ),
            EvidenceClaim(
                "asic",
                asic,
                "exact_model_catalog",
                (catalog_ref,),
            ),
            EvidenceClaim(
                "package_target",
                package_target,
                "implemented_experimental_host_build",
                (_TARGET_REF,),
            ),
        ),
        blockers=(
            "an implemented host package target does not identify the physical control-board PCB",
            "the unit boot-lock epoch, exact NAND geometry, and rootfs-window access are not supplied",
            "a model target does not waive package signing, unit identity, backup, readback, or restore gates",
        ),
        required_evidence=(
            "a direct PCB and A113D SoC observation from the same unit",
            "an exact stock-firmware date or lock-epoch observation plus the observed access handler",
            "read-only MTD geometry matching the package route and a verified full-rootfs backup/restore set",
            "a signed package bound to the exact target and unit MAC before transaction preparation",
        ),
        package_build_authorized=True,
    )


def _t21_package_recipe_target() -> AmlogicPackageAssessment:
    """Describe the retained T21 recipe without claiming a build or writer lane."""

    return AmlogicPackageAssessment(
        model_id="t21",
        marketing_name="Antminer T21",
        status=PackageEvidenceStatus.EXPERIMENTAL_PACKAGE_TARGET,
        package_target="am3-t21",
        claims=(
            EvidenceClaim(
                "model_runtime",
                "Exact Antminer T21 fw-info declares an Amlogic NAND runtime",
                "exact",
                (
                    "research/extractions/vnish-farm/t21/"
                    "awesome-1.2.6-aml-nand-install/rootfs/etc/fw-info",
                ),
            ),
            EvidenceClaim(
                "asic",
                "BM1368",
                "exact_model_catalog",
                ("research/models/MASTER_MODEL_CATALOG.md:95",),
            ),
            EvidenceClaim(
                "package_target",
                "am3-t21",
                "retained_noninstallable_recipe",
                (_T21_RECIPE_REF,),
            ),
        ),
        blockers=(
            "no authenticated capsule currently admits the T21 build target",
            "the native-image extractor and persistent installer explicitly refuse T21",
            "controller-specific NAND geometry, recovery offsets, and rollback are unproven",
        ),
        required_evidence=(
            "an exact controller-bound /proc/mtd and U-Boot environment capture",
            "a T21 recovery-flag offset with bounded write/readback proof",
            "an exact-target boot, restore, and rollback witness before writer admission",
        ),
        package_build_authorized=False,
    )


def _s21xp_package_only_target() -> AmlogicPackageAssessment:
    """Describe the buildable S21 XP package without runtime/write authority."""

    return AmlogicPackageAssessment(
        model_id="s21xp",
        marketing_name="Antminer S21 XP",
        status=PackageEvidenceStatus.EXPERIMENTAL_PACKAGE_TARGET,
        package_target="am3-s21xp",
        claims=(
            EvidenceClaim(
                "model_runtime",
                "Exact S21 XP fw-info declares an Amlogic NAND runtime",
                "exact",
                (
                    "research/extractions/vnish-farm/s21xp/"
                    "awesome-1.2.6-aml-nand-install/rootfs/etc/fw-info",
                ),
            ),
            EvidenceClaim(
                "asic",
                "BM1370",
                "exact_model_catalog",
                ("research/models/MASTER_MODEL_CATALOG.md:92",),
            ),
            EvidenceClaim(
                "package_target",
                "am3-s21xp",
                "buildable_noninstallable_package",
                (_S21XP_PACKAGE_REF,),
            ),
            EvidenceClaim(
                "production_chain_order",
                "ttyS3,ttyS2,ttyS1; former shared ttyS4 route refused",
                "three_independent_exact_artifacts",
                (
                    "projects/dcentos/tools/s21xp_production_route_evidence.py",
                    "projects/dcentos/dcentrald/dcentrald-common/src/s21xp_aml_evidence.rs",
                ),
            ),
        ),
        blockers=(
            "the package is an offline engineering artifact; native extraction, runtime staging, persistent install, and OTA are denied",
            "the exact ttyS3/ttyS2/ttyS1 chain route is not implemented in the HAL",
            "A3HB70501 declares PIC1704, but the production PIC framing and runtime controller path are unresolved",
            "exact storage geometry, boot, restore, rollback, and mining remain unwitnessed",
        ),
        required_evidence=(
            "a production-runtime trace binding the exact S21 XP chain and PIC protocols",
            "a direct controller/PCB identity and read-only storage/lock capture",
            "exact-target cold-boot, restore, rollback, and mining witnesses before any executor admission",
        ),
        package_build_authorized=True,
    )


def _x19xp_package_only_target(
    model_id: str,
    marketing_name: str,
    package_target: str,
    catalog_ref: str,
    runtime_ref: str,
) -> AmlogicPackageAssessment:
    """Describe a buildable X19 XP package without runtime/write authority."""

    return AmlogicPackageAssessment(
        model_id=model_id,
        marketing_name=marketing_name,
        status=PackageEvidenceStatus.EXPERIMENTAL_PACKAGE_TARGET,
        package_target=package_target,
        claims=(
            EvidenceClaim(
                "model_runtime",
                f"Exact {marketing_name} fw-info declares an Amlogic NAND runtime",
                "exact",
                (runtime_ref,),
            ),
            EvidenceClaim(
                "asic",
                "BM1366",
                "exact_model_catalog",
                (catalog_ref,),
            ),
            EvidenceClaim(
                "package_target",
                package_target,
                "buildable_noninstallable_package",
                (_X19XP_PACKAGE_REF,),
            ),
            EvidenceClaim(
                "production_chain_order",
                "ttyS3,ttyS2,ttyS1",
                "four_independent_exact_mapper_receipts",
                (
                    "projects/dcentos/tools/x19_aml_production_route_evidence.py",
                    "projects/dcentos/dcentrald/dcentrald-common/src/x19_aml_production_route.rs",
                ),
            ),
        ),
        blockers=(
            "the package is an offline engineering artifact; native extraction, runtime staging, persistent install, and OTA are denied",
            "deployed hashboard identity and PIC-versus-NoPic/PSU selection are unresolved",
            "electrical safe-off/order, cooling custody, cold-init unwind, and accepted shares are unwitnessed",
            "exact storage geometry, write/readback, boot selection, restore, and rollback are unwitnessed",
        ),
        required_evidence=(
            "a same-unit controller and deployed-hashboard identity capture",
            "exact PIC/PSU protocol, electrical safe lifecycle, and cooling/watchdog custody",
            "exact-target cold-boot, accepted-share, persistent write/readback, restore, and rollback witnesses before any executor admission",
        ),
        package_build_authorized=True,
    )


def _s19_variant(model_id: str, marketing_name: str, fw_ref: str) -> AmlogicPackageAssessment:
    return AmlogicPackageAssessment(
        model_id=model_id,
        marketing_name=marketing_name,
        status=PackageEvidenceStatus.REFUSED_ASIC_CONFLICT,
        package_target=None,
        claims=(
            EvidenceClaim(
                "model_runtime",
                f"Exact {marketing_name} fw-info declares platform=aml and install_type=nand",
                "exact",
                (fw_ref,),
            ),
            EvidenceClaim("asic", "BM1398", "conflicting", _S19_ASIC_BM1398),
            EvidenceClaim("asic", "BM1362", "conflicting", _S19_ASIC_BM1362),
            EvidenceClaim("asic", "BM1366", "conflicting", _S19_ASIC_BM1366),
            EvidenceClaim(
                "controller_pcb",
                "C76/C81 compatibility exists, but no exact PCB observation is held",
                "compatibility_only",
                ("tools/board_identifier.py:649",),
            ),
        ),
        blockers=(
            f"{marketing_name} ASIC identity conflicts across held catalogs: "
            "BM1398 vs BM1362; historical BHB428xx/BM1366 attribution retracted",
            "an exact C76/C81/C83/CBE PCB identity is not independently witnessed",
            "boot-lock epoch and exact NAND/rootfs geometry are not witnessed for this unit",
        ),
        required_evidence=(
            "a hashboard EEPROM/model-ID capture binding the exact board to one ASIC family",
            "a direct control-board PCB observation, not a model-to-PCB inference",
            "a read-only MTD geometry and boot-lock capture before any install planning",
        ),
    )


AMLOGIC_PACKAGE_EVIDENCE: dict[str, AmlogicPackageAssessment] = {
    "s9": AmlogicPackageAssessment(
        model_id="s9",
        marketing_name="Antminer S9",
        status=PackageEvidenceStatus.REFUSED_WRONG_CONTROLLER_FAMILY,
        package_target=None,
        claims=(
            EvidenceClaim(
                "controller_family",
                "Zynq AM1, not Amlogic A113D/AM3",
                "exact_family_boundary",
                ("projects/dcent-toolbox/src/dcent_toolbox/core/am1_legacy_external_media.py",),
            ),
        ),
        blockers=(
            "Antminer S9 belongs to the Zynq AM1 installation lane, not the Amlogic A113D lane",
        ),
        required_evidence=("delegate the exact observed S9 control board to the AM1 selector",),
    ),
    "s19": AmlogicPackageAssessment(
        model_id="s19",
        marketing_name="Antminer S19",
        status=PackageEvidenceStatus.REFUSED_AMBIGUOUS_MODEL,
        package_target=None,
        claims=(
            EvidenceClaim(
                "model_runtime",
                "The held AML corpus distinguishes S19 (88) from S19 (126)",
                "exact_variants_not_generic",
                _S19_AML_RUNTIME,
            ),
        ),
        blockers=(
            "plain S19 is not an exact package identity; S19 (88) and S19 (126) have separate evidence rows",
            "neither marketing-family membership nor an Amlogic controller observation resolves the ASIC conflict",
        ),
        required_evidence=(
            "the exact S19 (88) or S19 (126) model identity from the unit",
            "a hashboard EEPROM/model-ID capture binding the exact board to one ASIC family",
            "a direct PCB observation and read-only storage/lock capture",
        ),
    ),
    "s19-88": _s19_variant("s19-88", "Antminer S19 (88)", _S19_AML_RUNTIME[0]),
    "s19-126": _s19_variant("s19-126", "Antminer S19 (126)", _S19_AML_RUNTIME[1]),
    "s19pro": AmlogicPackageAssessment(
        model_id="s19pro",
        marketing_name="Antminer S19 Pro",
        status=PackageEvidenceStatus.REFUSED_MISSING_RUNTIME,
        package_target=None,
        claims=(
            EvidenceClaim(
                "model_controller",
                "Signed AMLCtrl_BHB42XXX payload for Antminer S19 Pro",
                "exact_encrypted_container",
                (
                    "Latest Bitmain FW/Antminer-S19-Pro-merge-release-20221226124238.bmu"
                    "#sha256=3df0d3b4be2079855e0901d3f0b3b5967dcc87ace00105c1a832ddc1821c529c",
                ),
            ),
            EvidenceClaim(
                "recovery_media",
                "S19 Pro Amlogic encrypted vendor burn image and U-Boot recipe",
                "exact_encrypted_container",
                (
                    "research/extractions/antminer-stock/s19pro/stock-20211119/"
                    "aml_upgrade_package_enc.img",
                    "research/extractions/antminer-stock/s19pro/stock-20211119/"
                    "aml_sdc_burn.ini",
                ),
            ),
            EvidenceClaim(
                "asic",
                "BM1398",
                "exact_model_catalog",
                ("research/models/MASTER_MODEL_CATALOG.md:48",),
            ),
            EvidenceClaim(
                "controller_pcb",
                "AMLCtrl/A113D family is exact; C76/C81 PCB revision is unresolved",
                "family_exact_pcb_unknown",
                (
                    "Latest Bitmain FW/Antminer-S19-Pro-merge-release-20221226124238.bmu",
                    "tools/board_identifier.py:649",
                ),
            ),
        ),
        blockers=(
            "the exact S19 Pro AMLCtrl payload is signed/encrypted; the held corpus does not "
            "expose a model-scoped plaintext kernel, DTB, or init/runtime contract",
            "the shared S21 A113D kernel is not independently proven equivalent for S19 Pro",
            "an exact C76/C81 PCB identity, boot-lock epoch, and NAND geometry are not witnessed",
        ),
        required_evidence=(
            "hash-pinned plaintext S19 Pro A113D kernel/DTB/runtime evidence or a proven "
            "byte-equivalence bridge to the shared A113D kernel",
            "a direct PCB observation and read-only storage/lock capture",
            "offline boot/init fixtures that bind the package identity to S19 Pro BM1398",
        ),
    ),
    "s19j": AmlogicPackageAssessment(
        model_id="s19j",
        marketing_name="Antminer S19j",
        status=PackageEvidenceStatus.REFUSED_MISSING_MODEL_RUNTIME,
        package_target=None,
        claims=(
            EvidenceClaim(
                "stock_container",
                "2022-12-26 S19j merge BMU has Zynq and BeagleBone entries only",
                "bounded_negative",
                (
                    "Latest Bitmain FW/Antminer-S19j-merge-release-20221226012642.bmu"
                    "#sha256=6d970a299da56e988960c56861e373384fb1d65cf3be41811a990906b77a8ef9",
                ),
            ),
            EvidenceClaim(
                "third_party_runtime",
                "AML binaries classified as s19j are sourced from S19j Plus or S19j XP packages",
                "different_marketing_models",
                (
                    "research/wave6-vnish-decrypted/_per_binary/"
                    "cgminer.s19j.1.2.6.aml.vnish.c9380f1a.json",
                    "research/wave6-vnish-decrypted/_per_binary/"
                    "cgminer.s19j.1.2.6.aml.vnish.49f0784c.json",
                ),
            ),
            EvidenceClaim(
                "asic",
                "BM1362, with early-bin BM1398 batches recorded",
                "batch_dependent",
                ("research/models/MASTER_MODEL_CATALOG.md:61",),
            ),
        ),
        blockers=(
            "no exact plain-S19j A113D NAND/SD runtime is held; S19j Plus/XP packages cannot "
            "be relabelled as S19j",
            "the exact S19j stock BMU does not contain an AMLCtrl entry",
            "controller PCB, exact batch ASIC, boot-lock epoch, and NAND geometry are unresolved",
        ),
        required_evidence=(
            "an exact fw-info or stock BMU entry binding model=S19j to platform=aml",
            "a hashboard identity capture resolving the batch-specific ASIC",
            "a direct PCB observation and read-only storage/lock capture",
        ),
    ),
    "s19jpro": _implemented_target(
        "s19jpro",
        "Antminer S19j Pro",
        "am3-s19jpro-aml",
        "BM1362",
        "research/models/MASTER_MODEL_CATALOG.md:62",
        "research/extractions/vnish-farm/s19jpro/"
        "awesome-1.2.6-aml-nand-install/rootfs/etc/fw-info",
    ),
    "s19jproplus": _implemented_target(
        "s19jproplus",
        "Antminer S19j Pro+",
        "am3-s19jproplus",
        "BM1362",
        "projects/dcentos/dcentrald/dcentrald-silicon-profiles/src/hashboard_catalog.rs:454",
        "research/extractions/vnish-farm/s19jpro-plus/"
        "vnishfarm-1.2.6-rc5-aml-nand-install/rootfs/etc/fw-info",
    ),
    "s19jproa": _implemented_target(
        "s19jproa",
        "Antminer S19j Pro A",
        "am3-s19jproa",
        "BM1362",
        "SUPPORT_MATRIX.md S19j Pro-A row (merge records BHB42603/31/51, "
        "APW12[117,118,119])",
        "research/firmware-archive/"
        "awesome-s19jpro-a-aml-nand-v1.2.6-install.tar.gz rootfs/etc/fw-info "
        "(miner=Antminer S19j Pro A, model=s19jpro-a; VR-05 round-5)",
    ),
    "s19xp": _x19xp_package_only_target(
        "s19xp",
        "Antminer S19 XP",
        "am3-s19xp",
        "research/models/MASTER_MODEL_CATALOG.md:76",
        "research/extractions/vnish-farm/s19xp/"
        "awesome-1.2.6-aml-nand-install/rootfs/etc/fw-info",
    ),
    "s19jxp": _x19xp_package_only_target(
        "s19jxp",
        "Antminer S19j XP",
        "am3-s19jxp",
        "projects/dcentos/dcentrald/dcentrald-silicon-profiles/src/hashboard_catalog.rs:462",
        "research/extractions/vnish-farm/s19j-xp/"
        "vnishfarm-1.2.6-rc5-aml-nand-install/rootfs/etc/fw-info",
    ),
    "s19kpro": _implemented_target(
        "s19kpro",
        "Antminer S19k Pro",
        "am3-s19k",
        "BM1366",
        "research/models/MASTER_MODEL_CATALOG.md:81",
        "research/extractions/vnish-farm/s19kpro/"
        "awesome-1.2.6-aml-nand-install/rootfs/etc/fw-info",
    ),
    "s21": _implemented_target(
        "s21",
        "Antminer S21",
        "am3-s21",
        "BM1368",
        "research/models/MASTER_MODEL_CATALOG.md:87",
        "research/extractions/vnish-farm/s21/"
        "awesome-1.2.6-aml-nand-install/rootfs/etc/fw-info",
    ),
    "s21plus": AmlogicPackageAssessment(
        model_id="s21plus",
        marketing_name="Antminer S21+",
        status=PackageEvidenceStatus.REFUSED_MISSING_PACKAGE_TARGET,
        package_target=None,
        claims=(
            EvidenceClaim(
                "model_runtime",
                "Exact fw-info binds Antminer S21+ / s21plus to platform=aml and NAND install",
                "exact",
                (
                    "research/extractions/re-armada/"
                    "vnish-1.2.7-s21plus-aml-nand-v1.2.7-install/rootfs/etc/fw-info"
                    "#sha256=439e6091a5aca734bcc5231e04b1c4afb15e3dec14f82fe56395813e30d85dbe",
                ),
            ),
            EvidenceClaim(
                "stock_package_controller_tuple",
                "Held S21+ air BMU is one opaque code-9 datafile; AMLCtrl is component-layout inference only",
                "package_tuple_inferred_non_authorizing",
                (
                    "Latest Bitmain FW/FR-1.15(250422-S21+).bmu"
                    "#sha256=d2a511bacb9ae8817706bd4ce9a2298b084f9d82b29495288e28b03cfa95a548",
                    "projects/dcent-toolbox/src/dcent_toolbox/core/"
                    "held_bitmain_bmu_corpus_manifest.py:183",
                    "projects/dcent-toolbox/src/dcent_toolbox/core/"
                    "held_s21_plus_generation_bmu_evidence.py:249",
                ),
            ),
            EvidenceClaim(
                "asic_topology",
                "BM1370; 55 chips per hashboard; 11 domains with 5 chips per domain",
                "corroborated_model_family",
                (
                    "research/extractions/s19k/live-probe-78-2026-04-29/"
                    "03-bosminer/model-list.json:363"
                    "#sha256=c79f56e2d2a3f1e593b21d8a79a5364b2997e76f09b2ee9167fac64d1bf7dfe0",
                    "internal development notes"
                    "epic-jig-hashboard-db-50models.json:2483"
                    "#sha256=ee95c052537ca91fdb7594ae3c0cf1d35911de39435836841e8ed79fb0dd633d",
                    *_EPIC_UMCOS_BOUNDARY_REFS,
                ),
            ),
            EvidenceClaim(
                "rejected_asic_derivative",
                "BM1368 from stale derivative tables; rejected because package/binary association was treated as exact chip identity without model-table data flow",
                "rejected_stale_misclassified_not_selector",
                (
                    "research/mining-bible-v1/0-firmware-intake/"
                    "binary-hash-map.md:54"
                    "#sha256=89a32200eacaf2db51e1415dc8c22489701de4ae14a62f3338ff4c7d529f1dcf",
                    "research/models/MASTER_MODEL_CATALOG.md:89"
                    "#sha256=fa1d96f98af2ffae40b746b9ac00aa8f589f887a84ebe82e179b1e8cf8a28b06",
                ),
            ),
            EvidenceClaim(
                "hashboard_variant_possibilities",
                "A3HB70701/02/03 are evidence-backed possibilities, not the identity of an unobserved unit",
                "possibilities_not_unit_identity",
                (
                    "research/extractions/s19k/live-probe-78-2026-04-29/"
                    "03-bosminer/model-list.json:363"
                    "#sha256=c79f56e2d2a3f1e593b21d8a79a5364b2997e76f09b2ee9167fac64d1bf7dfe0",
                    "internal development notes"
                    "epic-jig-hashboard-db-50models.json:2483"
                    "#sha256=ee95c052537ca91fdb7594ae3c0cf1d35911de39435836841e8ed79fb0dd633d",
                    "internal development notes"
                    "epic-jig-hashboard-db-50models.json:2692"
                    "#sha256=ee95c052537ca91fdb7594ae3c0cf1d35911de39435836841e8ed79fb0dd633d",
                    "internal development notes"
                    "epic-jig-hashboard-db-50models.json:2901"
                    "#sha256=ee95c052537ca91fdb7594ae3c0cf1d35911de39435836841e8ed79fb0dd633d",
                    "research/re-armada-2026-04-25/"
                    "thermal-vnish-1.2.7-s21plus-aml-nand.md:58"
                    "#sha256=81a9b62f59b8d79e2e80cf3c8b20c757fafb08382d7130a201bc9df9b1dfc3ff",
                    "research/re-armada-2026-04-25/"
                    "thermal-vnish-1.2.7-s21plus-aml-nand.md:59"
                    "#sha256=81a9b62f59b8d79e2e80cf3c8b20c757fafb08382d7130a201bc9df9b1dfc3ff",
                    "research/re-armada-2026-04-25/"
                    "thermal-vnish-1.2.7-s21plus-aml-nand.md:60"
                    "#sha256=81a9b62f59b8d79e2e80cf3c8b20c757fafb08382d7130a201bc9df9b1dfc3ff",
                    *_EPIC_UMCOS_BOUNDARY_REFS,
                ),
            ),
            EvidenceClaim(
                "hashboard_sensor_candidate_observations",
                "VNish-derived candidates: A3HB70701 has four switched sensors and A3HB70702/03 have two direct sensors; unresolved against ePIC-transcribed PIC1704/four-sensor rows",
                "candidate_unresolved_against_epic_transcription",
                (
                    "research/re-armada-2026-04-25/"
                    "thermal-vnish-1.2.7-s21plus-aml-nand.md:58"
                    "#sha256=81a9b62f59b8d79e2e80cf3c8b20c757fafb08382d7130a201bc9df9b1dfc3ff",
                    "research/re-armada-2026-04-25/"
                    "thermal-vnish-1.2.7-s21plus-aml-nand.md:59"
                    "#sha256=81a9b62f59b8d79e2e80cf3c8b20c757fafb08382d7130a201bc9df9b1dfc3ff",
                    "research/re-armada-2026-04-25/"
                    "thermal-vnish-1.2.7-s21plus-aml-nand.md:60"
                    "#sha256=81a9b62f59b8d79e2e80cf3c8b20c757fafb08382d7130a201bc9df9b1dfc3ff",
                    "internal development notes"
                    "epic-jig-hashboard-db-50models.json:2520"
                    "#sha256=ee95c052537ca91fdb7594ae3c0cf1d35911de39435836841e8ed79fb0dd633d",
                    "internal development notes"
                    "epic-jig-hashboard-db-50models.json:2729"
                    "#sha256=ee95c052537ca91fdb7594ae3c0cf1d35911de39435836841e8ed79fb0dd633d",
                    "internal development notes"
                    "epic-jig-hashboard-db-50models.json:2938"
                    "#sha256=ee95c052537ca91fdb7594ae3c0cf1d35911de39435836841e8ed79fb0dd633d",
                    *_EPIC_UMCOS_BOUNDARY_REFS,
                ),
            ),
            EvidenceClaim(
                "voltage_controller_candidates",
                "VNish-derived NoPic/direct and ePIC-transcribed PIC1704@0x20 claims are not an exact runtime binding",
                "unresolved_cross_scope",
                (
                    "research/re-armada-2026-04-25/"
                    "power-vnish-1.2.7-s21plus-aml-nand-v1.2.7-install.md:34"
                    "#sha256=1b7ca795cff88161b9c686bec3aeb22f122ce4acd92e8196fb5a98bb35d07221",
                    "internal development notes"
                    "epic-jig-hashboard-db-50models.json:2520"
                    "#sha256=ee95c052537ca91fdb7594ae3c0cf1d35911de39435836841e8ed79fb0dd633d",
                    "internal development notes",
                    *_EPIC_UMCOS_BOUNDARY_REFS,
                ),
            ),
            EvidenceClaim(
                "psu_candidates",
                "VNish-derived APW171215c/APW380 psu_proto_v2 and ePIC-transcribed APW17@0x10 are not an exact unit binding",
                "unresolved_cross_scope",
                (
                    "research/re-armada-2026-04-25/"
                    "power-vnish-1.2.7-s21plus-aml-nand-v1.2.7-install.md:19"
                    "#sha256=1b7ca795cff88161b9c686bec3aeb22f122ce4acd92e8196fb5a98bb35d07221",
                    "internal development notes"
                    "epic-jig-hashboard-db-50models.json:2658"
                    "#sha256=ee95c052537ca91fdb7594ae3c0cf1d35911de39435836841e8ed79fb0dd633d",
                    "internal development notes",
                    *_EPIC_UMCOS_BOUNDARY_REFS,
                ),
            ),
        ),
        blockers=(
            "the exact installed A3HB70701/02/03 revision and control-board revision are not witnessed",
            "the PIC/voltage-controller path is unresolved: a family table cannot select NoPic/direct or PIC1704 framing",
            "the exact PSU model, version bytes, bus, and psu_proto_v1/v2 dialect are not bound to one unit",
            "the stock air BMU payload remains opaque and exact boot-lock, NAND geometry, overlay, and rollback behavior are not witnessed",
        ),
        required_evidence=(
            "an exact EEPROM board-ID capture binding A3HB70701/02/03 to the observed unit and sensor topology",
            "a direct control-board PCB/SoC revision observation from that same unit",
            "a read-only I2C trace or model-specific executable path deciding NoPic/direct versus the actual PIC protocol",
            "an exact PSU identity/version capture and model-specific psu_proto_v1/v2 transaction path",
            "a read-only storage/lock/boot capture or extracted stock payload proving geometry, overlay, and rollback behavior",
        ),
    ),
    "s21pro": _implemented_target(
        "s21pro",
        "Antminer S21 Pro",
        "am3-s21pro",
        "BM1370",
        "research/models/MASTER_MODEL_CATALOG.md:91",
        "research/extractions/vnish-farm/s21pro/"
        "awesome-1.2.6-aml-nand-install/rootfs/etc/fw-info",
    ),
    "s21xp": _s21xp_package_only_target(),
    "t21": _t21_package_recipe_target(),
}


def assess_amlogic_lock_state(value: object) -> AmlogicLockAssessment:
    """Explain the recovery ceiling for an observed date or exact epoch token.

    Dates classify the same three corpus epochs used by the Amlogic route probe.
    Classification is guidance only: no epoch makes a generic handler, a model
    package, or a persistent write safe by itself.
    """

    observed_date: Optional[date] = None
    if isinstance(value, date):
        observed_date = value
    elif isinstance(value, str):
        try:
            observed_date = date.fromisoformat(value.strip())
        except ValueError:
            observed_date = None

    if observed_date is not None:
        if observed_date < date(2024, 3, 1):
            epoch = "pre_lock"
        elif observed_date < date(2025, 9, 1):
            epoch = "usb_window"
        else:
            epoch = "usb_blocked"
    else:
        aliases = {
            "prelock": "pre_lock",
            "premarch2024": "pre_lock",
            "usbwindow": "usb_window",
            "march2024august2025": "usb_window",
            "usbblocked": "usb_blocked",
            "september2025plus": "usb_blocked",
        }
        epoch = aliases.get(_token(value), "unknown")

    if epoch == "pre_lock":
        return AmlogicLockAssessment(
            epoch=epoch,
            status=LockEvidenceStatus.PRE_LOCK_NEEDS_UNIT_EVIDENCE,
            generic_usb_recovery_authorized=False,
            blockers=(
                "a pre-March-2024 date does not prove root access, a matching signed recovery image, or physical PCB identity",
            ),
            required_evidence=(
                "the exact unit's root-shell/rootfs-window state or model-matched signed recovery handler",
                "direct PCB, NAND geometry, backup, readback, and restore evidence",
            ),
        )
    if epoch == "usb_window":
        return AmlogicLockAssessment(
            epoch=epoch,
            status=LockEvidenceStatus.USB_WINDOW_NEEDS_HANDLER_EVIDENCE,
            generic_usb_recovery_authorized=False,
            blockers=(
                "March-2024 through August-2025 is only a recovery possibility window; date alone does not prove that this firmware accepts a handler",
            ),
            required_evidence=(
                "a positively identified model-matched signed SD or USB world-mode handler for this firmware",
                "direct PCB, exact geometry, unit backup/readback, and restore evidence",
            ),
        )
    if epoch == "usb_blocked":
        return AmlogicLockAssessment(
            epoch=epoch,
            status=LockEvidenceStatus.LATE_LOCK_REFUSED,
            generic_usb_recovery_authorized=False,
            blockers=(
                "September-2025+ stock is corpus-blocked for generic web/USB recovery",
                "an implemented model package target does not override the late-lock recovery refusal",
            ),
            required_evidence=(
                "an already-held root shell on the exact unit, or a positively observed model-matched signed handler accepted by that exact firmware",
                "direct PCB, exact geometry, unit backup/readback, and restore evidence",
            ),
        )
    return AmlogicLockAssessment(
        epoch="unknown",
        status=LockEvidenceStatus.REFUSED_UNKNOWN_EPOCH,
        generic_usb_recovery_authorized=False,
        blockers=("the stock-firmware date/lock epoch is unknown or not an exact supported token",),
        required_evidence=(
            "an exact YYYY-MM-DD stock-firmware date or one of pre_lock, usb_window, usb_blocked",
        ),
    )


def _token(value: object) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value or "").lower())


def _normalize_model(value: object) -> str:
    raw = str(value or "").strip().lower()
    if "+" in raw:
        plus_token = _token(raw.replace("+", "plus"))
        plus_aliases = {
            "s19jproplus": "s19jproplus",
            "s19jproa": "s19jproa",
            "antminers19jproplus": "s19jproplus",
            "s21plus": "s21plus",
            "antminers21plus": "s21plus",
        }
        if plus_token in plus_aliases:
            return plus_aliases[plus_token]
    token = _token(raw)
    aliases = {
        "s9": "s9",
        "antminers9": "s9",
        "s19": "s19",
        "antminers19": "s19",
        "s1988": "s19-88",
        "antminers1988": "s19-88",
        "s19126": "s19-126",
        "antminers19126": "s19-126",
        "s19pro": "s19pro",
        "antminers19pro": "s19pro",
        "s19j": "s19j",
        "antminers19j": "s19j",
        "s19jpro": "s19jpro",
        "antminers19jpro": "s19jpro",
        "s19jproplus": "s19jproplus",
            "s19jproa": "s19jproa",
        "antminers19jproplus": "s19jproplus",
        "s19xp": "s19xp",
        "antminers19xp": "s19xp",
        "s19jxp": "s19jxp",
        "antminers19jxp": "s19jxp",
        "s19k": "s19kpro",
        "s19kpro": "s19kpro",
        "antminers19kpro": "s19kpro",
        "s21": "s21",
        "antminers21": "s21",
        "s21plus": "s21plus",
        "antminers21plus": "s21plus",
        "s21pro": "s21pro",
        "antminers21pro": "s21pro",
        "s21xp": "s21xp",
        "antminers21xp": "s21xp",
        "t21": "t21",
        "antminert21": "t21",
    }
    return aliases.get(token, token)


def assess_amlogic_package_model(model: object) -> AmlogicPackageAssessment:
    """Return the exact held-evidence ceiling for ``model`` without I/O."""

    model_id = _normalize_model(model)
    assessment = AMLOGIC_PACKAGE_EVIDENCE.get(model_id)
    if assessment is not None:
        return assessment
    return AmlogicPackageAssessment(
        model_id=model_id,
        marketing_name=str(model or "").strip(),
        status=PackageEvidenceStatus.REFUSED_UNKNOWN_MODEL,
        package_target=None,
        claims=(),
        blockers=(
            "no exact row exists in the bounded A113D package evidence inventory; "
            "family or substring fallback is forbidden",
        ),
        required_evidence=("an exact supported inventory model label with model-scoped evidence",),
    )
