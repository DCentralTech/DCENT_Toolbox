# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Generated Python mirror for dcent-schema capability contracts."""

from __future__ import annotations

from enum import Enum


class _VocabEnum(str, Enum):
    def __str__(self) -> str:
        return str.__str__(self)

    def __format__(self, spec: str) -> str:
        return str.__format__(self, spec)


CAPABILITY_SCHEMA_VERSION = 3

RUNTIME_CAPABILITY_VALUES = ('detect', 'inventory', 'monitoring', 'pools-read', 'pools-rw', 'config-read', 'config-rw', 'reboot', 'logs-read', 'backup', 'restore', 'flash-ota', 'flash-otawww', 'nvs-gen', 'settings-patch', 'asic-options', 'statistics', 'identify', 'wifi-scan', 'power-control')
INSTALL_CAPABILITY_VALUES = ('auth-ssh', 'root-ssh', 'persistent-install', 'runtime-install', 'restore-verified', 'recovery-staged', 'backup', 'physical-sd-card', 'luxos-uninstall', 'vnish-cgminer-detected', 'target-sysupgrade-first-install-capsule', 'bcb100-accept-unverified', 'http-ota-or-usb-serial', 'manifest-board-match', 'stock-bmu-root-flasher', 't21-controller-specific-storage-map', 't21-recovery-flag-offset', 't21-write-readback-proof', 't21-rollback-witness', 'bb-nand-first-install-capsule', 'stock95-signed-capsule')
PLANNER_OUTCOME_VALUES = ('supported', 'ota-supported', 'runtime-only', 'evidence-gap')
PROOF_SCOPE_VALUES = ('exact_target', 'exact_target_lab_only', 'local_artifact_only', 'passthrough_only', 'desk_evidence_only', 'physical_media_required', 'upload_only_boot_pending', 'signed_stock95_capsule_device_attestation_required')

class RuntimeCapability(_VocabEnum):
    DETECT = 'detect'
    INVENTORY = 'inventory'
    MONITORING = 'monitoring'
    POOLS_READ = 'pools-read'
    POOLS_RW = 'pools-rw'
    CONFIG_READ = 'config-read'
    CONFIG_RW = 'config-rw'
    REBOOT = 'reboot'
    LOGS_READ = 'logs-read'
    BACKUP = 'backup'
    RESTORE = 'restore'
    FLASH_OTA = 'flash-ota'
    FLASH_OTAWWW = 'flash-otawww'
    NVS_GEN = 'nvs-gen'
    SETTINGS_PATCH = 'settings-patch'
    ASIC_OPTIONS = 'asic-options'
    STATISTICS = 'statistics'
    IDENTIFY = 'identify'
    WIFI_SCAN = 'wifi-scan'
    POWER_CONTROL = 'power-control'

class InstallCapability(_VocabEnum):
    AUTH_SSH = 'auth-ssh'
    ROOT_SSH = 'root-ssh'
    PERSISTENT_INSTALL = 'persistent-install'
    RUNTIME_INSTALL = 'runtime-install'
    RESTORE_VERIFIED = 'restore-verified'
    RECOVERY_STAGED = 'recovery-staged'
    BACKUP = 'backup'
    PHYSICAL_SD_CARD = 'physical-sd-card'
    LUXOS_UNINSTALL = 'luxos-uninstall'
    VNISH_CGMINER_DETECTED = 'vnish-cgminer-detected'
    TARGET_SYSUPGRADE_FIRST_INSTALL_CAPSULE = 'target-sysupgrade-first-install-capsule'
    BCB100_ACCEPT_UNVERIFIED = 'bcb100-accept-unverified'
    HTTP_OTA_OR_USB_SERIAL = 'http-ota-or-usb-serial'
    MANIFEST_BOARD_MATCH = 'manifest-board-match'
    STOCK_BMU_ROOT_FLASHER = 'stock-bmu-root-flasher'
    T21_CONTROLLER_SPECIFIC_STORAGE_MAP = 't21-controller-specific-storage-map'
    T21_RECOVERY_FLAG_OFFSET = 't21-recovery-flag-offset'
    T21_WRITE_READBACK_PROOF = 't21-write-readback-proof'
    T21_ROLLBACK_WITNESS = 't21-rollback-witness'
    BB_NAND_FIRST_INSTALL_CAPSULE = 'bb-nand-first-install-capsule'
    STOCK95_SIGNED_CAPSULE = 'stock95-signed-capsule'

class PlannerOutcome(_VocabEnum):
    SUPPORTED = 'supported'
    OTA_SUPPORTED = 'ota-supported'
    RUNTIME_ONLY = 'runtime-only'
    EVIDENCE_GAP = 'evidence-gap'

class ProofScope(_VocabEnum):
    EXACT_TARGET = 'exact_target'
    EXACT_TARGET_LAB_ONLY = 'exact_target_lab_only'
    LOCAL_ARTIFACT_ONLY = 'local_artifact_only'
    PASSTHROUGH_ONLY = 'passthrough_only'
    DESK_EVIDENCE_ONLY = 'desk_evidence_only'
    PHYSICAL_MEDIA_REQUIRED = 'physical_media_required'
    UPLOAD_ONLY_BOOT_PENDING = 'upload_only_boot_pending'
    SIGNED_STOCK95_CAPSULE_DEVICE_ATTESTATION_REQUIRED = 'signed_stock95_capsule_device_attestation_required'

class DeviceFamily(_VocabEnum):
    ANTMINER = 'antminer'
    ESP = 'esp'
    WHATSMINER = 'whatsminer'
    AVALON = 'avalon'
    INNOSILICON = 'innosilicon'
    UNKNOWN = 'unknown'

class SupportTier(_VocabEnum):
    STABLE = 'stable'
    BETA = 'beta'
    EXPERIMENTAL = 'experimental'
    UNSUPPORTED = 'unsupported'
    UNKNOWN = 'unknown'

class AsicFamily(_VocabEnum):
    BITMAIN_BM13XX = 'bitmain-bm13xx'
    MICROBT_K_SERIES = 'microbt-k-series'
    CANAAN_A31XX = 'canaan-a31xx'
    INNOSILICON_GN = 'innosilicon-gn'
    ESP_BITAXE = 'esp-bitaxe'
    UNKNOWN = 'unknown'

class FanControlMode(_VocabEnum):
    NONE = 'none'
    FIXED_PWM = 'fixed-pwm'
    PWM_AND_TACH = 'pwm-and-tach'
    AM2_C49_PWM = 'am2-c49-pwm'
    AM2_C52_PWM = 'am2-c52-pwm'
    EMC2101 = 'emc2101'
    EMC2103 = 'emc2103'
    EMC2302 = 'emc2302'
    UNKNOWN = 'unknown'

class TempSensorClass(_VocabEnum):
    DIE = 'die'
    BOARD_I2C = 'board-i2c'
    LM75 = 'lm75'
    TMP42X = 'tmp42x'
    XADC = 'xadc'
    VR_CONTROLLER = 'vr-controller'
    UNKNOWN = 'unknown'

class PsuMode(_VocabEnum):
    BYPASS = 'bypass'
    AUTO_DETECT = 'auto-detect'
    PMBUS_MONITOR = 'pmbus-monitor'
    UNKNOWN = 'unknown'

class ControllerKind(_VocabEnum):
    PIC16F1704 = 'pic16f1704'
    DSPIC33EP = 'dspic33ep'
    TAS_NO_PIC = 'tas-no-pic'
    EEPROM = 'eeprom'
    PSU = 'psu'
    UNKNOWN = 'unknown'

class IdentityConfidence(_VocabEnum):
    EXACT = 'exact'
    HIGH = 'high'
    LOW = 'low'
    UNKNOWN = 'unknown'

class CapabilityErrorKind(_VocabEnum):
    UNSUPPORTED = 'unsupported'
    CONFLICT = 'conflict'
    UNKNOWN_HARDWARE = 'unknown-hardware'

__all__ = (
    'CAPABILITY_SCHEMA_VERSION',
    'RUNTIME_CAPABILITY_VALUES',
    'INSTALL_CAPABILITY_VALUES',
    'PLANNER_OUTCOME_VALUES',
    'PROOF_SCOPE_VALUES',
    'RuntimeCapability',
    'InstallCapability',
    'PlannerOutcome',
    'ProofScope',
    'DeviceFamily',
    'SupportTier',
    'AsicFamily',
    'FanControlMode',
    'TempSensorClass',
    'PsuMode',
    'ControllerKind',
    'IdentityConfidence',
    'CapabilityErrorKind',
)
