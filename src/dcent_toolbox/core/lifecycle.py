# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Device lifecycle coverage — makes "is the lifecycle complete?" executable.

The mission is a *complete device lifecycle* across supported hardware:
discovery → identification → verification → backup → install → recovery →
rollback → diagnostics → acceptance → health → support-bundle. Those stages
were implicit — each an ad-hoc command — so "which stages does the toolbox
cover, and where are the gaps?" was unanswerable. This module makes it a
computed answer.

:class:`LifecycleStage` is the ordered canonical stage set. ``_COMMAND_STAGES``
maps every top-level CLI command to the stage(s) it serves (``META_COMMANDS`` are
the non-device-lifecycle ones — help, tui, fleet-ops, security, …). A drift test
(``tests/test_lifecycle_coverage.py``) asserts EVERY registered command is
classified, so a new command must declare where in the lifecycle it lives.
:func:`build_lifecycle_coverage` then reports, per stage, whether the toolbox
implements it and with which commands — and :func:`uncovered_stages` is the
honest gap list.
"""

from __future__ import annotations

from enum import Enum
from typing import Dict, List, Tuple


class LifecycleStage(str, Enum):
    """The canonical device-lifecycle stages, in operator order."""

    DISCOVERY = "discovery"
    IDENTIFICATION = "identification"
    HARDWARE_VERIFICATION = "hardware-verification"
    COMPATIBILITY_VERIFICATION = "compatibility-verification"
    FIRMWARE_COMPATIBILITY = "firmware-compatibility"
    BACKUP_EXISTING_FIRMWARE = "backup-existing-firmware"
    EXPORT_CONFIGURATION = "export-configuration"
    INSTALL = "install-dcentos"
    RECOVERY_MODE = "recovery-mode"
    ROLLBACK = "rollback"
    FACTORY_RESTORE = "factory-restore"
    CONFIGURATION_MIGRATION = "configuration-migration"
    UPGRADE = "upgrade"
    DOWNGRADE = "downgrade"
    DIAGNOSTICS = "diagnostics"
    LOG_COLLECTION = "log-collection"
    PERFORMANCE_VALIDATION = "performance-validation"
    THERMALS = "thermals"
    POWER_VALIDATION = "power-validation"
    ASIC_DETECTION = "asic-detection"
    BOARD_DETECTION = "board-detection"
    EEPROM_VALIDATION = "eeprom-validation"
    PIC_VALIDATION = "pic-validation"
    HASHBOARD_VALIDATION = "hashboard-validation"
    ACCEPTANCE_TESTING = "acceptance-testing"
    HEALTH_SCORING = "health-scoring"
    SUPPORT_BUNDLE = "support-bundle-generation"


S = LifecycleStage

# Top-level command → the lifecycle stage(s) it serves. A command may serve
# several. Keep this in lockstep with the CLI: the drift gate fails if a
# registered command is neither here nor in META_COMMANDS.
_COMMAND_STAGES: Dict[str, Tuple[LifecycleStage, ...]] = {
    "am2-first-install": (S.INSTALL,),
    "aml-autoscript-install": (S.INSTALL,),
    "artifact": (S.FIRMWARE_COMPATIBILITY,),
    "bb-execution-media": (S.HARDWARE_VERIFICATION,),
    "bb-nand-first-install": (S.INSTALL,),
    "bb-recovery-media": (S.RECOVERY_MODE,),
    "beta": (S.ACCEPTANCE_TESTING,),
    "board-advisor": (S.COMPATIBILITY_VERIFICATION,),
    "describe-amlsecu-boot": (S.IDENTIFICATION,),
    "describe-zynq-boot": (S.IDENTIFICATION,),
    "discover": (S.DISCOVERY,),
    "firstlight": (S.IDENTIFICATION,),
    "firstlight-census": (S.DISCOVERY,),
    "identify": (S.IDENTIFICATION,),
    "k230": (S.FIRMWARE_COMPATIBILITY,),
    "migrate": (S.CONFIGURATION_MIGRATION,),
    "nano3-recovery": (S.RECOVERY_MODE,),
    "oracle-bmu": (S.IDENTIFICATION,),
    "preflight": (S.COMPATIBILITY_VERIFICATION,),
    "prepare": (S.COMPATIBILITY_VERIFICATION,),
    "receipts": (S.ACCEPTANCE_TESTING,),
    "revert": (S.ROLLBACK,),
    "s19k-aml-first-install": (S.INSTALL,),
    "s21-management-media": (S.HARDWARE_VERIFICATION,),
    "self-update": (S.UPGRADE,),
    "stock-nand-writer": (S.INSTALL,),
    "stock-unlock": (S.INSTALL,),
    "verify-fwtool": (S.FIRMWARE_COMPATIBILITY,),
    "whatsminer-avenues": (S.COMPATIBILITY_VERIFICATION,),
    "whatsminer-dialect": (S.IDENTIFICATION,),
    "whatsminer-first-install": (S.INSTALL,),
    "whatsminer-phase0": (S.COMPATIBILITY_VERIFICATION,),
    "xil25-stamp": (S.COMPATIBILITY_VERIFICATION,),
    "scan": (S.DISCOVERY,),
    "detect": (S.DISCOVERY, S.IDENTIFICATION, S.FIRMWARE_COMPATIBILITY, S.BOARD_DETECTION),
    "fingerprint": (S.DISCOVERY, S.IDENTIFICATION, S.ASIC_DETECTION, S.BOARD_DETECTION),
    "ipreport": (S.DISCOVERY,),
    "info": (S.IDENTIFICATION,),
    "probe": (S.IDENTIFICATION, S.HARDWARE_VERIFICATION, S.DIAGNOSTICS),
    # Includes bounded held-artifact evidence analyzers/materializers such as
    # AM3-BB vendor SD inspection. It deliberately does not classify as INSTALL.
    "package": (S.IDENTIFICATION, S.COMPATIBILITY_VERIFICATION, S.FIRMWARE_COMPATIBILITY),
    "unpack": (S.IDENTIFICATION, S.FIRMWARE_COMPATIBILITY),
    "doctor": (S.HARDWARE_VERIFICATION, S.DIAGNOSTICS, S.HEALTH_SCORING, S.BOARD_DETECTION),
    "diagnose": (S.HARDWARE_VERIFICATION, S.DIAGNOSTICS, S.HASHBOARD_VALIDATION),
    "pvt": (S.HARDWARE_VERIFICATION,),
    "boot-phase": (S.HARDWARE_VERIFICATION, S.DIAGNOSTICS),
    "support": (S.COMPATIBILITY_VERIFICATION, S.FIRMWARE_COMPATIBILITY, S.SUPPORT_BUNDLE),
    "backup": (S.BACKUP_EXISTING_FIRMWARE, S.EXPORT_CONFIGURATION),
    "config": (S.EXPORT_CONFIGURATION,),
    "pools": (S.EXPORT_CONFIGURATION,),
    "import": (S.CONFIGURATION_MIGRATION,),
    "migrate-config": (S.CONFIGURATION_MIGRATION, S.EXPORT_CONFIGURATION),
    "install": (S.INSTALL, S.ROLLBACK, S.FACTORY_RESTORE, S.COMPATIBILITY_VERIFICATION),
    "flash": (S.INSTALL,),
    "unlock": (S.INSTALL,),
    "build": (S.INSTALL,),
    "build-flash": (S.INSTALL,),
    "sdcard": (S.INSTALL, S.RECOVERY_MODE),
    "execute": (S.INSTALL,),
    "ota": (S.UPGRADE, S.INSTALL),
    "upgrade": (S.UPGRADE,),
    "amlogic-unlock": (S.DOWNGRADE, S.INSTALL),
    # Exact offline board/package/layout route selection; never a flasher.
    "amlogic-route": (
        S.IDENTIFICATION,
        S.BOARD_DETECTION,
        S.FIRMWARE_COMPATIBILITY,
        S.COMPATIBILITY_VERIFICATION,
    ),
    # Cross-family, controller-first offline dispatch. This is not INSTALL:
    # the selected specialist command must independently authorize execution.
    "controlboard-route": (
        S.IDENTIFICATION,
        S.BOARD_DETECTION,
        S.FIRMWARE_COMPATIBILITY,
        S.COMPATIBILITY_VERIFICATION,
    ),
    # Current UART surface identifies/plans recovery but stops before opening
    # a live write boundary, so do not represent it as INSTALL.
    "uart": (S.BOARD_DETECTION, S.RECOVERY_MODE),
    "recover": (S.RECOVERY_MODE, S.ROLLBACK, S.HARDWARE_VERIFICATION),
    # Exact already-open CV1835 capability preflight plus reversible managed
    # candidate bytes. Deliberately NOT INSTALL: it starts no payload and
    # installs no boot hook or OS.
    "cv1835-runtime": (S.COMPATIBILITY_VERIFICATION, S.ROLLBACK),
    # `dcent recovery media|verify|list` — the known-good SD recovery-media
    # producer (hardware-enablement queue rank 39). Host-side only: it emits a
    # regular .img + sha256 manifest from held bytes, never opens a block
    # device and never contacts a miner, so it serves RECOVERY_MODE without
    # being a device action.
    "recovery": (S.RECOVERY_MODE,),
    "factory-reset": (S.FACTORY_RESTORE, S.RECOVERY_MODE, S.ROLLBACK),
    "diag": (S.DIAGNOSTICS, S.LOG_COLLECTION, S.SUPPORT_BUNDLE, S.HEALTH_SCORING),
    "forensics": (S.DIAGNOSTICS,),
    "live": (S.DIAGNOSTICS,),
    "soak": (S.DIAGNOSTICS, S.PERFORMANCE_VALIDATION),
    "monitor": (S.DIAGNOSTICS, S.LOG_COLLECTION),
    "stats": (S.PERFORMANCE_VALIDATION,),
    "verify-mining": (S.ACCEPTANCE_TESTING, S.PERFORMANCE_VALIDATION, S.HASHBOARD_VALIDATION),
    "accept": (S.ACCEPTANCE_TESTING, S.HEALTH_SCORING, S.PERFORMANCE_VALIDATION, S.THERMALS),
    "fan": (S.THERMALS,),
    "tune": (S.THERMALS, S.PERFORMANCE_VALIDATION),
    "autotune": (S.THERMALS, S.PERFORMANCE_VALIDATION),
    "pdu": (S.POWER_VALIDATION,),
    "curtail": (S.POWER_VALIDATION,),
    "sleep": (S.POWER_VALIDATION,),
    "wake": (S.POWER_VALIDATION,),
    "asic": (S.ASIC_DETECTION, S.PIC_VALIDATION),
    "eeprom": (S.EEPROM_VALIDATION, S.ASIC_DETECTION, S.HASHBOARD_VALIDATION),
    "decrypt-bmu-s21": (S.EEPROM_VALIDATION,),
    "extract-bmu": (S.EEPROM_VALIDATION,),
    "verify-bmu": (S.EEPROM_VALIDATION,),
    "nvs": (S.EXPORT_CONFIGURATION, S.CONFIGURATION_MIGRATION),
    "leaderboard": (S.PERFORMANCE_VALIDATION,),
}

#: Commands that are not part of the per-device lifecycle (UX / fleet-ops /
#: security / chat / scene): they are honest non-stage commands, not gaps.
META_COMMANDS: frozenset = frozenset({
    "help", "completion", "env-vars", "memory", "nfo", "achievements", "creature",
    "changelog", "fund", "tui", "bot", "ssh", "stratum", "diff", "locate",
    "fleet", "fleet-serve", "serve", "sitemap",           # fleet-scope (orthogonal to per-device)
    "audit", "clean", "harden", "password",  # security-scope
    "autopilot", "rules",                   # automation-scope
    "reboot",                               # a bare device action, not a lifecycle stage
    "lifecycle",                            # this very report — meta, not a stage
    "simulate",                             # offline fake-miner dev/test harness
})


def classify_command(name: str) -> Tuple[LifecycleStage, ...]:
    """Return the lifecycle stages a command serves (empty tuple for META/unknown)."""
    return _COMMAND_STAGES.get(name, ())


def is_meta_command(name: str) -> bool:
    return name in META_COMMANDS


def build_lifecycle_coverage() -> dict:
    """Per-stage coverage: which stages the toolbox implements + with which commands.

    Deterministic, schema-versioned envelope. A stage with an empty ``commands``
    list is an honest GAP (no command implements it yet).
    """
    by_stage: Dict[LifecycleStage, List[str]] = {stage: [] for stage in LifecycleStage}
    for command, stages in _COMMAND_STAGES.items():
        for stage in stages:
            by_stage[stage].append(command)

    stages = []
    for stage in LifecycleStage:
        commands = sorted(by_stage[stage])
        stages.append({
            "stage": stage.value,
            "covered": bool(commands),
            "command_count": len(commands),
            "commands": commands,
        })
    covered = sum(1 for s in stages if s["covered"])
    return {
        "schema_version": 1,
        "kind": "lifecycle_coverage",
        "note": (
            "BREADTH coverage — whether at least one command implements each "
            "stage. It does NOT measure per-platform depth or maturity: a "
            "'covered' stage may still be shallow or gated on some SKUs."
        ),
        "total_stages": len(stages),
        "covered_stages": covered,
        "coverage_pct": round(100.0 * covered / len(stages), 1) if stages else 0.0,
        "stages": stages,
    }


def uncovered_stages() -> List[str]:
    """Stage slugs with no implementing command (the honest gap list)."""
    return [s["stage"] for s in build_lifecycle_coverage()["stages"] if not s["covered"]]
