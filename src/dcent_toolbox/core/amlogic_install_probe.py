# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline Amlogic control-board identity and install-route selection.

This is deliberately a *probe result consumer*, not a network probe and not a
flasher.  Callers provide observations captured elsewhere (or loaded from an
offline evidence file).  The module normalizes those observations, rejects
unknown/conflicting identity, and returns a declarative route.  It contains no
socket, SSH, USB, subprocess, filesystem-write, or NAND-write code.

The safety distinction is important for Bitmain A113D boards:

* a miner model does not identify a C76/C81/C83/CBE PCB;
* the held ``aml_sdc_burn.ini`` is a full-erasure vendor card-burn recipe, not
  evidence that DCENT_OS can generically boot from SD;
* stock web OTA is checked by the compiled ``FileParser`` RSA path; and
* the DCENT rootfs-window contract is admitted only for the exact current
  ``am3-aml`` geometry.  The size-sum pairing ``0x05700000``/``0x05300000``
  (mtd5 base ``0x06100000``) is refused; physical mtd5 is ``0x06700000``.

Evidence anchors (all held in the workspace):

* research/security/2026-05-21-bitmain-signature-bypass-version-table.md
  rows 11-13 (compiled validator and three lock epochs);
* research/firmware-archive/bitmain-amlogic-downgrade/aml_sdc_burn.ini
  (``erase_bootloader=1``, ``erase_flash=1``);
* research/extractions/vnish-farm/*/*-aml-sd-update/fw_extracted/install.sh
  (the distinct update rail writes ``aml_boot_package.enc`` to ``/dev/mtd4``);
* dcentos/scripts/lib/am3_geometry.sh (current rootfs window);
* dcentos/scripts/build_amlogic_native_install.sh (implemented
  DCENT package targets); and
* ``tools/board_identifier.py`` plus ``CONTROL_BOARD_SECURITY.md`` for the
  medium-confidence model/PCB compatibility constraints.  Those constraints
  validate an explicit PCB observation; they never infer the PCB.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from enum import Enum
import re
from typing import Any, Iterable, Mapping, Optional

from dcent_toolbox.core.amlogic_package_evidence import assess_amlogic_package_model

__all__ = [
    "AMLOGIC_EVIDENCE_REFS",
    "AM3_ROOTFS_GEOMETRY",
    "AmlogicInstallEvidence",
    "AmlogicInstallIdentity",
    "AmlogicInstallDecision",
    "AmlogicInstallRoute",
    "AmlogicModelProfile",
    "DecisionStatus",
    "EvidenceState",
    "InstallRouteId",
    "LockEpoch",
    "MODEL_PROFILES",
    "SourceFirmware",
    "StorageGeometry",
    "classify_lock_epoch",
    "normalize_amlogic_model",
    "probe_amlogic_install",
]


class EvidenceState(str, Enum):
    """Tri-state observation used for handlers, access, and physical ports."""

    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"


class SourceFirmware(str, Enum):
    STOCK = "stock"
    VNISH = "vnish"
    BRAIINS = "braiins"
    DCENTOS = "dcentos"
    UNKNOWN = "unknown"


class LockEpoch(str, Enum):
    PRE_LOCK = "pre_lock"
    USB_WINDOW = "usb_window"
    USB_BLOCKED = "usb_blocked"
    UNKNOWN = "unknown"


class InstallRouteId(str, Enum):
    SSH_ROOTFS_WINDOW = "ssh_rootfs_window"
    SIGNED_SD_RECOVERY_THEN_SSH = "signed_sd_recovery_then_ssh_rootfs_window"
    SIGNED_USB_WORLD_MODE_THEN_SSH = "signed_usb_world_mode_then_ssh_rootfs_window"


class DecisionStatus(str, Enum):
    EXPERIMENTAL = "experimental"
    REFUSED = "refused"


@dataclass(frozen=True)
class StorageGeometry:
    """A single observed NAND/rootfs-window layout."""

    mtd_device: str
    rootfs_offset: int
    rootfs_window: int
    erase_size: int
    erase_count: int
    recovery_flag_offset: int

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "StorageGeometry":
        return cls(
            mtd_device=str(value.get("mtd_device", "")),
            rootfs_offset=_parse_int(value.get("rootfs_offset")),
            rootfs_window=_parse_int(value.get("rootfs_window")),
            erase_size=_parse_int(value.get("erase_size")),
            erase_count=_parse_int(value.get("erase_count")),
            recovery_flag_offset=_parse_int(value.get("recovery_flag_offset")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "mtd_device": self.mtd_device,
            "rootfs_offset": self.rootfs_offset,
            "rootfs_window": self.rootfs_window,
            "erase_size": self.erase_size,
            "erase_count": self.erase_count,
            "recovery_flag_offset": self.recovery_flag_offset,
        }


# This mirrors dcentos/scripts/lib/am3_geometry.sh. Keeping every
# field in the equality comparison makes a stale/mixed geometry fail closed.
AM3_ROOTFS_GEOMETRY = StorageGeometry(
    mtd_device="/dev/mtd5",
    rootfs_offset=0x05100000,
    rootfs_window=0x02800000,
    erase_size=131072,
    erase_count=320,
    recovery_flag_offset=0x04D00000,
)


@dataclass(frozen=True)
class AmlogicModelProfile:
    """Declarative compatibility constraints; never an identity detector."""

    model_id: str
    compatible_pcbs: frozenset[str]
    dcent_package_target: Optional[str]
    vendor_package_targets: frozenset[str] = frozenset()


# PCB associations are MEDIUM-confidence research constraints.  Exact PCB ID
# is still mandatory input.  A missing DCENT target is an honest capability
# gap: recovery media may exist, but a complete DCENT_OS install route does not.
MODEL_PROFILES: dict[str, AmlogicModelProfile] = {
    "s19": AmlogicModelProfile(
        "s19", frozenset({"C76", "C81"}), None, frozenset({"amlctrl_bhb42xxx"})
    ),
    "s19pro": AmlogicModelProfile(
        "s19pro", frozenset({"C76", "C81"}), None, frozenset({"amlctrl_bhb42xxx"})
    ),
    "s19j": AmlogicModelProfile("s19j", frozenset({"C76"}), None, frozenset({"amlctrl_bhb42xxx"})),
    "s19jpro": AmlogicModelProfile(
        "s19jpro",
        frozenset({"C76", "C81"}),
        "am3-s19jpro-aml",
        frozenset({"amlctrl_bhb42xxx", "amlctrl_bhb42601", "amlctrl_bhb42801"}),
    ),
    "s19jproplus": AmlogicModelProfile(
        "s19jproplus",
        frozenset({"C76", "C81"}),
        "am3-s19jproplus",
        frozenset({"amlctrl_bhb42xxx", "amlctrl_bhb42612"}),
    ),
    # S19j Pro-A (VR-05, round-5 2026-11-05): hardware revision of the S19j
    # Pro on the same AML carrier — per the held VNish jpro-a package the
    # kernel/DTB/bitstream are byte-identical to jpro; only the ramdisk
    # (cgminer/hwscan) and the fw-info model key differ ("Antminer S19j Pro
    # A" / "s19jpro-a"). Merge evidence: SUPPORT_MATRIX S19j Pro-A row,
    # BHB42603/31/51, APW12[117,118,119]. Previously misclassified to the
    # broad amlogic-s19j branch (no heuristic token).
    "s19jproa": AmlogicModelProfile(
        "s19jproa",
        frozenset({"C76", "C81"}),
        "am3-s19jproa",
        frozenset({"amlctrl_bhb42xxx", "amlctrl_bhb42601", "amlctrl_bhb42603"}),
    ),
    "s19xp": AmlogicModelProfile(
        "s19xp",
        frozenset({"C76", "C81", "C83"}),
        "am3-s19xp",
        frozenset({"amlctrl_bhb56xxx"}),
    ),
    "s19jxp": AmlogicModelProfile(
        "s19jxp", frozenset({"C83"}), "am3-s19jxp", frozenset({"amlctrl_bhb56xxx"})
    ),
    "s19kpro": AmlogicModelProfile(
        "s19kpro",
        frozenset({"C81", "C83"}),
        "am3-s19k",
        frozenset({"amlctrl_bhb56xxx"}),
    ),
    "s21": AmlogicModelProfile("s21", frozenset({"C81", "C83"}), "am3-s21"),
    "s21plus": AmlogicModelProfile("s21plus", frozenset({"CBE"}), None),
    "s21pro": AmlogicModelProfile("s21pro", frozenset({"CBE"}), "am3-s21pro"),
    "s21xp": AmlogicModelProfile("s21xp", frozenset({"CBE"}), "am3-s21xp"),
    "t21": AmlogicModelProfile(
        "t21", frozenset({"C81", "C83"}), "am3-t21", frozenset({"amlctrl_bhb6870x"})
    ),
}


AMLOGIC_EVIDENCE_REFS: tuple[str, ...] = (
    "research/security/2026-05-21-bitmain-signature-bypass-version-table.md:92",
    "research/security/2026-05-21-bitmain-signature-bypass-version-table.md:94",
    "research/firmware-archive/bitmain-amlogic-downgrade/aml_sdc_burn.ini",
    "research/s21/2026-05-16-aml-autoscript-sdc-burn-decode.md",
    "projects/dcentos/scripts/lib/am3_geometry.sh",
    "projects/dcentos/scripts/build_amlogic_native_install.sh",
    "tools/board_identifier.py:649",
    "Latest Bitmain FW/Antminer-S19-XP-merge-release-20250208020137.bmu",
    "Latest Bitmain FW/FR-1.28(251010-S19k Pro).bmu",
    "Latest Bitmain FW/FR-1.20(251113-T21).bmu",
)


@dataclass(frozen=True)
class AmlogicInstallEvidence:
    """Raw, possibly redundant offline observations from one target.

    Repeated values allow callers to preserve provenance from several sources.
    More than one distinct normalized value is a conflict and is refused.
    Empty observations are unknown and are also refused when load-bearing.
    """

    model_observations: tuple[str, ...] = ()
    pcb_observations: tuple[str, ...] = ()
    soc_observations: tuple[str, ...] = ()
    source_firmware_observations: tuple[str, ...] = ()
    stock_firmware_dates: tuple[date, ...] = ()
    lock_epoch_observations: tuple[str, ...] = ()
    dcent_package_target_observations: tuple[str, ...] = ()
    vendor_package_target_observations: tuple[str, ...] = ()
    storage_observations: tuple[StorageGeometry, ...] = ()
    root_shell_observations: tuple[str, ...] = ()
    rootfs_window_observations: tuple[str, ...] = ()
    sd_slot_observations: tuple[str, ...] = ()
    sd_handler_observations: tuple[str, ...] = ()
    micro_usb_observations: tuple[str, ...] = ()
    usb_world_mode_handler_observations: tuple[str, ...] = ()
    recovery_media_signed_observations: tuple[str, ...] = ()
    recovery_model_observations: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "AmlogicInstallEvidence":
        """Build evidence from JSON/YAML-shaped offline data without I/O."""

        dates = tuple(_parse_date(v) for v in _as_tuple(value.get("stock_firmware_dates")))
        storage = tuple(
            v if isinstance(v, StorageGeometry) else StorageGeometry.from_mapping(v)
            for v in _as_tuple(value.get("storage_observations"))
        )
        fields = {
            name: tuple(str(v) for v in _as_tuple(value.get(name)))
            for name in (
                "model_observations",
                "pcb_observations",
                "soc_observations",
                "source_firmware_observations",
                "lock_epoch_observations",
                "dcent_package_target_observations",
                "vendor_package_target_observations",
                "root_shell_observations",
                "rootfs_window_observations",
                "sd_slot_observations",
                "sd_handler_observations",
                "micro_usb_observations",
                "usb_world_mode_handler_observations",
                "recovery_media_signed_observations",
                "recovery_model_observations",
                "evidence_refs",
            )
        }
        return cls(stock_firmware_dates=dates, storage_observations=storage, **fields)


@dataclass(frozen=True)
class AmlogicInstallIdentity:
    model: str
    pcb: str
    soc: str
    source_firmware: SourceFirmware
    stock_firmware_date: Optional[date]
    lock_epoch: LockEpoch
    dcent_package_target: str
    storage: StorageGeometry

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "pcb": self.pcb,
            "soc": self.soc,
            "source_firmware": self.source_firmware.value,
            "stock_firmware_date": (
                self.stock_firmware_date.isoformat() if self.stock_firmware_date else None
            ),
            "lock_epoch": self.lock_epoch.value,
            "dcent_package_target": self.dcent_package_target,
            "storage": self.storage.to_dict(),
        }


@dataclass(frozen=True)
class AmlogicInstallRoute:
    route_id: InstallRouteId
    phases: tuple[str, ...]
    destructive_after_authorization: bool = True
    maturity: str = "experimental"

    def to_dict(self) -> dict[str, Any]:
        return {
            "route_id": self.route_id.value,
            "phases": list(self.phases),
            "destructive_after_authorization": self.destructive_after_authorization,
            "maturity": self.maturity,
        }


@dataclass(frozen=True)
class AmlogicInstallDecision:
    status: DecisionStatus
    identity: Optional[AmlogicInstallIdentity]
    route: Optional[AmlogicInstallRoute]
    blockers: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    required_evidence: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = AMLOGIC_EVIDENCE_REFS
    device_contact: str = "none"
    destructive_execution: bool = False

    @property
    def admitted(self) -> bool:
        return self.status is DecisionStatus.EXPERIMENTAL and self.route is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "admitted": self.admitted,
            "device_contact": self.device_contact,
            "destructive_execution": self.destructive_execution,
            "identity": self.identity.to_dict() if self.identity else None,
            "route": self.route.to_dict() if self.route else None,
            "blockers": list(self.blockers),
            "warnings": list(self.warnings),
            "required_evidence": list(self.required_evidence),
            "evidence_refs": list(self.evidence_refs),
        }


def classify_lock_epoch(firmware_date: date) -> LockEpoch:
    if firmware_date < date(2024, 3, 1):
        return LockEpoch.PRE_LOCK
    if firmware_date < date(2025, 9, 1):
        return LockEpoch.USB_WINDOW
    return LockEpoch.USB_BLOCKED


def probe_amlogic_install(evidence: AmlogicInstallEvidence) -> AmlogicInstallDecision:
    """Resolve exact identity and choose a safe route; refuse on every gap.

    Passing this function never authorizes a write.  An admitted decision is an
    Experimental *plan* whose later execution still needs the normal backup,
    package-signature, explicit operator-confirmation, readback, watchdog, and
    rollback gates.
    """

    blockers: list[str] = []
    warnings: list[str] = []
    required: list[str] = []

    model = _resolve_one(
        evidence.model_observations, _normalize_model, "miner model", blockers, required
    )
    pcb = _resolve_one(
        evidence.pcb_observations, _normalize_pcb, "control-board PCB", blockers, required
    )
    soc = _resolve_one(evidence.soc_observations, _normalize_soc, "SoC", blockers, required)
    source_text = _resolve_one(
        evidence.source_firmware_observations,
        _normalize_source,
        "source firmware",
        blockers,
        required,
    )
    source = (
        SourceFirmware(source_text) if source_text in SourceFirmware._value2member_map_ else None
    )

    dates = sorted(set(evidence.stock_firmware_dates))
    if len(dates) > 1:
        blockers.append(
            "conflicting stock firmware dates: " + ", ".join(v.isoformat() for v in dates)
        )
    firmware_date = dates[0] if len(dates) == 1 else None

    epoch_text = _resolve_one(
        evidence.lock_epoch_observations,
        _normalize_epoch,
        "boot-lock epoch",
        blockers,
        required,
        missing_is_error=False,
    )
    explicit_epoch = (
        LockEpoch(epoch_text) if epoch_text in LockEpoch._value2member_map_ else LockEpoch.UNKNOWN
    )
    dated_epoch = classify_lock_epoch(firmware_date) if firmware_date else LockEpoch.UNKNOWN
    if explicit_epoch is not LockEpoch.UNKNOWN and dated_epoch is not LockEpoch.UNKNOWN:
        if explicit_epoch is not dated_epoch:
            blockers.append(
                "boot-lock epoch conflicts with stock firmware date: "
                f"{explicit_epoch.value} vs {dated_epoch.value}"
            )
    epoch = explicit_epoch if explicit_epoch is not LockEpoch.UNKNOWN else dated_epoch
    if epoch is LockEpoch.UNKNOWN:
        required.append("an exact boot-lock epoch or an exact stock firmware build date")

    package_target = _resolve_one(
        evidence.dcent_package_target_observations,
        _normalize_package_target,
        "DCENT package target",
        blockers,
        required,
    )
    vendor_target = _resolve_one(
        evidence.vendor_package_target_observations,
        _normalize_vendor_target,
        "vendor package target",
        blockers,
        required,
        missing_is_error=False,
    )

    storage = _resolve_storage(evidence.storage_observations, blockers, required)
    root_shell = _resolve_state(evidence.root_shell_observations, "root shell", blockers, required)
    rootfs_window = _resolve_state(
        evidence.rootfs_window_observations,
        "rootfs-window compatibility",
        blockers,
        required,
    )
    sd_slot = _resolve_state(evidence.sd_slot_observations, "SD slot", blockers, required)
    sd_handler = _resolve_state(
        evidence.sd_handler_observations, "SD burn handler", blockers, required
    )
    micro_usb = _resolve_state(
        evidence.micro_usb_observations, "micro-USB device port", blockers, required
    )
    usb_handler = _resolve_state(
        evidence.usb_world_mode_handler_observations,
        "USB world-mode handler",
        blockers,
        required,
    )
    recovery_signed = _resolve_state(
        evidence.recovery_media_signed_observations,
        "signed recovery media",
        blockers,
        required,
    )
    recovery_model = _resolve_one(
        evidence.recovery_model_observations,
        _normalize_model,
        "recovery-media model",
        blockers,
        required,
        missing_is_error=False,
    )

    profile = MODEL_PROFILES.get(model or "")
    if model and profile is None:
        blockers.append(f"unsupported or unknown Amlogic model identity: {model}")
    if soc and soc != "A113D":
        blockers.append(f"SoC {soc} is not the Amlogic A113D/AXG lane")
    if pcb and pcb not in {"C76", "C81", "C83", "CBE"}:
        blockers.append(f"PCB {pcb} is not one of C76/C81/C83/CBE")
    if profile and pcb and pcb not in profile.compatible_pcbs:
        blockers.append(
            f"model/PCB conflict: {model} is not evidenced on {pcb}; "
            f"allowed explicit PCB observations are {sorted(profile.compatible_pcbs)}"
        )

    if source is SourceFirmware.UNKNOWN:
        blockers.append("source firmware is unknown")
    if source is None and source_text:
        blockers.append(f"unrecognized source firmware: {source_text}")

    package_only_model = model in {"s19xp", "s19jxp", "s21xp", "t21"}
    if profile:
        if package_only_model:
            blockers.append(
                f"{model} Amlogic persistent installation is policy-denied: the held "
                "package is an offline engineering artifact with no writer authority"
            )
            assessment = assess_amlogic_package_model(model)
            blockers.extend(assessment.blockers)
            required.extend(assessment.required_evidence)
        if profile.dcent_package_target is None:
            blockers.append(
                f"{model} has no implemented DCENT_OS Amlogic Buildroot package target; "
                "recovery evidence alone cannot complete an install"
            )
            assessment = assess_amlogic_package_model(model)
            if assessment.model_id == model:
                blockers.extend(assessment.blockers)
                required.extend(assessment.required_evidence)
        elif package_target and package_target != profile.dcent_package_target:
            blockers.append(
                f"DCENT package/model conflict: {package_target} != "
                f"{profile.dcent_package_target} for {model}"
            )
        if vendor_target and profile.vendor_package_targets:
            if vendor_target not in profile.vendor_package_targets:
                blockers.append(
                    f"vendor package/model conflict: {vendor_target} is not one of "
                    f"{sorted(profile.vendor_package_targets)} for {model}"
                )

    if not package_only_model and storage and storage != AM3_ROOTFS_GEOMETRY:
        blockers.append(
            "storage geometry does not exactly match the current am3-aml rootfs-window "
            f"contract: observed={storage.to_dict()} expected={AM3_ROOTFS_GEOMETRY.to_dict()}"
        )
    if not package_only_model and rootfs_window is not EvidenceState.AVAILABLE:
        required.append(
            "verified rootfs-window compatibility including boot persistence and recovery flag"
        )

    if sd_handler is EvidenceState.AVAILABLE and sd_slot is EvidenceState.UNAVAILABLE:
        blockers.append("SD burn handler reported available but the target reports no SD slot")
    if usb_handler is EvidenceState.AVAILABLE and micro_usb is EvidenceState.UNAVAILABLE:
        blockers.append(
            "USB world-mode handler reported available but the target reports no micro-USB port"
        )

    identity: Optional[AmlogicInstallIdentity] = None
    if all((model, pcb, soc, source, package_target, storage)) and epoch is not LockEpoch.UNKNOWN:
        identity = AmlogicInstallIdentity(
            model=model,
            pcb=pcb,
            soc=soc,
            source_firmware=source,
            stock_firmware_date=firmware_date,
            lock_epoch=epoch,
            dcent_package_target=package_target,
            storage=storage,
        )

    # Identity and target blockers must stop route consideration.  Required
    # evidence is deduplicated at return; unknown non-selected media rails do
    # not block a verified SSH route.
    hard_identity_block = bool(blockers) or identity is None
    route: Optional[AmlogicInstallRoute] = None
    if not hard_identity_block and rootfs_window is EvidenceState.AVAILABLE:
        if root_shell is EvidenceState.AVAILABLE:
            route = AmlogicInstallRoute(
                route_id=InstallRouteId.SSH_ROOTFS_WINDOW,
                phases=(
                    "validate the model-matched DCENT package offline",
                    "capture and independently verify the stock/rootfs backup",
                    "perform the separately operator-gated rootfs-window install over the held shell",
                    "read back, reboot under watchdog, and prove first-boot commit/rollback",
                ),
            )
        else:
            if recovery_signed is not EvidenceState.AVAILABLE:
                required.append("a signature-verified, model-matched recovery artifact")
            if not recovery_model:
                required.append("the exact recovery artifact model target")
            elif recovery_model != model:
                blockers.append(
                    f"recovery-media/model conflict: recovery targets {recovery_model}, target is {model}"
                )

            recovery_ready = recovery_signed is EvidenceState.AVAILABLE and recovery_model == model
            if recovery_ready and sd_slot is EvidenceState.AVAILABLE:
                if sd_handler is EvidenceState.AVAILABLE:
                    route = AmlogicInstallRoute(
                        route_id=InstallRouteId.SIGNED_SD_RECOVERY_THEN_SSH,
                        phases=(
                            "prepare model-matched signed vendor/VNish Amlogic card-burn media",
                            "use the separately authorized recovery workflow to obtain a serviceable shell",
                            "re-probe exact PCB, source firmware, and NAND geometry after recovery",
                            "chain into the separately gated SSH rootfs-window install",
                        ),
                    )
                else:
                    required.append(
                        "positive SD burn-handler evidence for this exact bootloader build"
                    )
            elif recovery_ready and usb_handler is EvidenceState.AVAILABLE:
                if micro_usb is EvidenceState.AVAILABLE:
                    route = AmlogicInstallRoute(
                        route_id=InstallRouteId.SIGNED_USB_WORLD_MODE_THEN_SSH,
                        phases=(
                            "stage a model-matched signed Amlogic recovery package",
                            "use the separately authorized USB world-mode recovery workflow",
                            "re-probe exact PCB, source firmware, and NAND geometry after recovery",
                            "chain into the separately gated SSH rootfs-window install",
                        ),
                    )
                else:
                    required.append("positive micro-USB device-port evidence")
            else:
                if sd_slot is not EvidenceState.AVAILABLE:
                    required.append(
                        "positive physical SD-slot evidence (do not infer it from PCB family)"
                    )
                if usb_handler is not EvidenceState.AVAILABLE:
                    required.append(
                        "positive USB world-mode handler evidence for the exact bootloader"
                    )

    if source is SourceFirmware.STOCK:
        warnings.append(
            "stock web OTA is not selected: held binaries enforce RSA through compiled FileParser"
        )
        if epoch is LockEpoch.USB_BLOCKED:
            warnings.append(
                "September-2025+ stock is corpus-blocked for generic web/USB; only an exact "
                "observed handler or an already-held root shell can override that medium-confidence default"
            )

    if blockers or route is None:
        if route is None and not blockers:
            blockers.append("no install route has all of its evidence preconditions satisfied")
        return AmlogicInstallDecision(
            status=DecisionStatus.REFUSED,
            identity=identity,
            route=None,
            blockers=_dedupe(blockers),
            warnings=_dedupe(warnings),
            required_evidence=_dedupe(required),
            evidence_refs=_dedupe(AMLOGIC_EVIDENCE_REFS + evidence.evidence_refs),
        )

    return AmlogicInstallDecision(
        status=DecisionStatus.EXPERIMENTAL,
        identity=identity,
        route=route,
        warnings=_dedupe(warnings),
        required_evidence=(),
        evidence_refs=_dedupe(AMLOGIC_EVIDENCE_REFS + evidence.evidence_refs),
    )


def _as_tuple(value: Any) -> tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, (tuple, list)):
        return tuple(value)
    return (value,)


def _parse_int(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean is not an integer geometry value")
    if isinstance(value, int):
        return value
    text = str(value or "").strip()
    if not text:
        raise ValueError("missing integer geometry value")
    return int(text, 0)


def _parse_date(value: Any) -> date:
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value))


def _token(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value or "").lower())


def _normalize_model(value: Any) -> str:
    raw = str(value or "").strip().lower()
    # Preserve the marketing ``+`` before the generic token normalizer drops
    # punctuation; otherwise S21+ would be silently misclassified as S21.
    if "+" in raw:
        plus_token = _token(raw.replace("+", "plus"))
        if plus_token in {"s21plus", "antminers21plus"}:
            return "s21plus"
        if plus_token in {"s19jproplus", "antminers19jproplus"}:
            return "s19jproplus"
    token = _token(raw)
    aliases = {
        "antminers19": "s19",
        "antminers19pro": "s19pro",
        "antminers19j": "s19j",
        "antminers19jpro": "s19jpro",
        # "Antminer S19j Pro A" (held jpro-a fw-info, VR-05); the hyphenated
        # "s19jpro-a" form tokenizes to "s19jproa" without an alias.
        "antminers19jproa": "s19jproa",
        "antminers19jproplus": "s19jproplus",
        "antminers19xp": "s19xp",
        "antminers19jxp": "s19jxp",
        "antminers19kpro": "s19kpro",
        "s19k": "s19kpro",
        "antminers21": "s21",
        "antminers21plus": "s21plus",
        "antminers21pro": "s21pro",
        "antminers21xp": "s21xp",
        "antminert21": "t21",
    }
    return aliases.get(token, token)


def normalize_amlogic_model(value: Any) -> str:
    """Return the route selector's canonical model token.

    This public wrapper lets offline artifact validators compare a captured
    model with the already-resolved route identity without duplicating (and
    eventually drifting from) the marketing-name alias table.  It does not
    infer a PCB, SoC, storage layout, or package target.
    """

    return _normalize_model(value)


def _normalize_pcb(value: Any) -> str:
    raw = str(value or "").strip().upper()
    token = _token(raw)
    for pcb in ("C76", "C81", "C83", "CBE"):
        pcb_token = pcb.lower()
        if token in {pcb_token, f"ctrl{pcb_token}"} or token.startswith(f"{pcb_token}v"):
            return pcb
    return raw


def _normalize_soc(value: Any) -> str:
    token = _token(value)
    if "a113d" in token or "mesonaxg" in token or token in {"axg", "a113series"}:
        return "A113D"
    return str(value or "").strip().upper()


def _normalize_source(value: Any) -> str:
    if isinstance(value, SourceFirmware):
        return value.value
    token = _token(value)
    aliases = {
        "bitmain": "stock",
        "bitmainstock": "stock",
        "stockbitmain": "stock",
        "awesome": "vnish",
        "vnishfarm": "vnish",
        "braiinsos": "braiins",
        "bos": "braiins",
        "dcentos": "dcentos",
    }
    if token.startswith("vnish") or token.startswith("awesome"):
        return SourceFirmware.VNISH.value
    if token.startswith("braiins") or token.startswith("bos"):
        return SourceFirmware.BRAIINS.value
    if token.startswith("dcentos"):
        return SourceFirmware.DCENTOS.value
    return aliases.get(token, token or "unknown")


def _normalize_epoch(value: Any) -> str:
    if isinstance(value, LockEpoch):
        return value.value
    token = _token(value)
    aliases = {
        "prelock": "pre_lock",
        "premarch2024": "pre_lock",
        "usbwindow": "usb_window",
        "march2024august2025": "usb_window",
        "usbblocked": "usb_blocked",
        "september2025plus": "usb_blocked",
    }
    return aliases.get(token, token or "unknown")


def _normalize_package_target(value: Any) -> str:
    return str(value or "").strip().lower()


def _normalize_vendor_target(value: Any) -> str:
    return str(value or "").strip().lower()


def _normalize_state(value: Any) -> str:
    if isinstance(value, EvidenceState):
        return value.value
    if isinstance(value, bool):
        return EvidenceState.AVAILABLE.value if value else EvidenceState.UNAVAILABLE.value
    token = _token(value)
    if token in {"available", "present", "verified", "yes", "true", "1", "supported"}:
        return EvidenceState.AVAILABLE.value
    if token in {"unavailable", "absent", "blocked", "no", "false", "0", "unsupported"}:
        return EvidenceState.UNAVAILABLE.value
    return EvidenceState.UNKNOWN.value


def _resolve_one(
    values: Iterable[Any],
    normalizer: Any,
    label: str,
    blockers: list[str],
    required: list[str],
    *,
    missing_is_error: bool = True,
) -> Optional[str]:
    normalized = sorted({normalizer(v) for v in values if str(v).strip()})
    if len(normalized) > 1:
        blockers.append(f"conflicting {label} observations: {normalized}")
        return None
    if not normalized:
        if missing_is_error:
            required.append(f"one exact {label} observation")
        return None
    return normalized[0]


def _resolve_state(
    values: Iterable[Any],
    label: str,
    blockers: list[str],
    required: list[str],
) -> EvidenceState:
    normalized = sorted({_normalize_state(v) for v in values})
    if len(normalized) > 1:
        blockers.append(f"conflicting {label} observations: {normalized}")
        return EvidenceState.UNKNOWN
    if not normalized or normalized[0] == EvidenceState.UNKNOWN.value:
        return EvidenceState.UNKNOWN
    return EvidenceState(normalized[0])


def _resolve_storage(
    values: Iterable[StorageGeometry], blockers: list[str], required: list[str]
) -> Optional[StorageGeometry]:
    unique = list(dict.fromkeys(values))
    if len(unique) > 1:
        blockers.append("conflicting storage geometry observations")
        return None
    if not unique:
        required.append("one exact storage geometry observation")
        return None
    return unique[0]


def _dedupe(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(v for v in values if v))
