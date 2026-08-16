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
    "dcentos/dcentrald/dcentrald-silicon-profiles/src/hashboard_catalog.rs:445",
    "dcentos/dcentrald/dcentrald-silicon-profiles/src/hashboard_catalog.rs:451",
)
_S19_ASIC_BM1366 = (
    "research/profiles/MASTER_PROFILE_CATALOG.md:59",
    "research/profiles/MASTER_PROFILE_CATALOG.md:79",
)

_TARGET_REF = "dcentos/scripts/build_amlogic_native_install.sh"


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
                ("src/dcent_toolbox/core/am1_legacy_external_media.py",),
            ),
        ),
        blockers=(
            "Antminer S9 belongs to the Zynq AM1 installation lane, not the Amlogic A113D lane",
        ),
        required_evidence=(
            "delegate the exact observed S9 control board to the AM1 selector",
        ),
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
        "dcentos/dcentrald/dcentrald-silicon-profiles/src/hashboard_catalog.rs:454",
        "research/extractions/vnish-farm/s19jpro-plus/"
        "vnishfarm-1.2.6-rc5-aml-nand-install/rootfs/etc/fw-info",
    ),
    "s19xp": _implemented_target(
        "s19xp",
        "Antminer S19 XP",
        "am3-s19xp",
        "BM1366",
        "research/models/MASTER_MODEL_CATALOG.md:76",
        "research/extractions/vnish-farm/s19xp/"
        "awesome-1.2.6-aml-nand-install/rootfs/etc/fw-info",
    ),
    "s19jxp": _implemented_target(
        "s19jxp",
        "Antminer S19j XP",
        "am3-s19jxp",
        "BM1366",
        "dcentos/dcentrald/dcentrald-silicon-profiles/src/hashboard_catalog.rs:462",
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
        status=PackageEvidenceStatus.REFUSED_ASIC_CONFLICT,
        package_target=None,
        claims=(
            EvidenceClaim(
                "model_runtime",
                "fw-info binds Antminer S21+ / s21plus to platform=aml and NAND install",
                "exact",
                (
                    "research/re-armada-2026-04-25/"
                    "power-vnish-1.2.7-s21plus-aml-nand-v1.2.7-install.md:5",
                ),
            ),
            EvidenceClaim(
                "asic",
                "BM1368",
                "conflicting",
                (
                    "research/mining-bible-v1/0-firmware-intake/"
                    "binary-hash-map.md:54",
                    "research/models/MASTER_MODEL_CATALOG.md:89",
                ),
            ),
            EvidenceClaim(
                "asic",
                "BM1370",
                "conflicting",
                (
                    "research/re-armada-2026-04-25/power-synthesis.md:37",
                    "research/re-armada-2026-04-25/"
                    "power-vnish-1.2.7-s21plus-aml-nand-v1.2.7-install.md:6",
                ),
            ),
            EvidenceClaim(
                "hashboard_sensor_variant",
                "A3HB70701 has four switched sensors; A3HB70702/703 have two direct sensors",
                "variant_specific",
                (
                    "research/re-armada-2026-04-25/"
                    "thermal-vnish-1.2.7-s21plus-aml-nand.md:58",
                    "research/re-armada-2026-04-25/"
                    "thermal-vnish-1.2.7-s21plus-aml-nand.md:59",
                    "research/re-armada-2026-04-25/"
                    "thermal-vnish-1.2.7-s21plus-aml-nand.md:60",
                ),
            ),
            EvidenceClaim(
                "controller_pcb",
                "CBE is a compatibility constraint, not an observed identity",
                "compatibility_only",
                ("tools/board_identifier.py:649",),
            ),
        ),
        blockers=(
            "S21+ ASIC identity conflicts across exact-model held sources: BM1368 vs BM1370",
            "unified cgminer chip-driver strings cannot resolve which ASIC is populated",
            "the exact A3HB7070x hashboard/sensor variant and CBE PCB identity are not witnessed",
            "boot-lock epoch and NAND/rootfs geometry are not witnessed",
        ),
        required_evidence=(
            "an EEPROM/model-ID or chip-response capture binding the unit to BM1368 or BM1370",
            "the exact A3HB70701/702/703 identity and sensor topology",
            "a direct CBE PCB observation and read-only storage/lock capture",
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
    "s21xp": _implemented_target(
        "s21xp",
        "Antminer S21 XP",
        "am3-s21xp",
        "BM1370",
        "research/models/MASTER_MODEL_CATALOG.md:92",
        "research/extractions/vnish-farm/s21xp/"
        "awesome-1.2.6-aml-nand-install/rootfs/etc/fw-info",
    ),
    "t21": _implemented_target(
        "t21",
        "Antminer T21",
        "am3-t21",
        "BM1368",
        "research/models/MASTER_MODEL_CATALOG.md:95",
        "research/extractions/vnish-farm/t21/"
        "awesome-1.2.6-aml-nand-install/rootfs/etc/fw-info",
    ),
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
        blockers=(
            "the stock-firmware date/lock epoch is unknown or not an exact supported token",
        ),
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
        required_evidence=(
            "an exact supported inventory model label with model-scoped evidence",
        ),
    )
