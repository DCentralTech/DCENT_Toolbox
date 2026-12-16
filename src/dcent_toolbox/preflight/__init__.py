# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent_toolbox.preflight — host-side preflight gates.

These gates run BEFORE any target-contacting work (`GATHER_STATE` SSH
probes, I²C dumps, NAND writes, etc.). They are intentionally cheap and
fail-closed: when they fire, the install never reaches the target.

Modules:

- ``retired``: MAC-pinned retirement registry. Hardware-bricked units
  (e.g. `lab unit` after the 2026-04-29 hb2 EEPROM corruption / dsPIC
  fw=0x86 lockout) are listed here so future operators cannot
  accidentally flash, mine, or autotune them. Recovery is physical
  rework, not software, so the registry survives until the unit is
  electrically restored.

- ``vnish_iocs``: thin path-driven detectors for the VNish
  ``atlas@anthill.farm`` SSH backdoor key and the
  ``etc/factory/hotelfee.json`` devfee config. Mirrors the richer
  artifact-tree audit in ``vnish_security_audit`` (DCENT-2026-008/009)
  with a smaller API surface for use inside the install GATHER_STATE
  preflight.

- ``hashcore_root``: detector for the Hashcore Toolkit universal SHA-512
  root hash injected into ``/etc/shadow`` (DCENT-2026-011 / memory rule
  ).

- ``secure_boot_blob``: tarball scanner that blocks any uploaded
  sysupgrade archive containing the Amlogic A113D ``SECURE_BOOT_SET``
  eFuse-burning blob. **Refusal is unconditional — no override flag.**
  Memory rule:.

- ``sig_bypass_matrix``: host-side, ``device_contact: none`` compiled
  Bitmain post-July-2019 web-signature-bypass version matrix (PR-018 /
  R11-8). Given a detected ``(model, firmware_date)`` it returns which
  bypass method (CGI-overwrite / runme.sh-patcher) to attempt, or a
  conservative ``NOT_WEB_SIGNATURE_RAIL`` / ``NOT_BYPASSABLE`` /
  ``UNKNOWN_NEEDS_HARDWARE`` verdict. Strict on known-bad, conservative
  on unknown. Source matrix:
  research/security/2026-05-16-bitmain-sig-bypass-version-matrix.md.
  Data-only; NOT yet wired into the install planner (tracked
  follow-up PR-018-FU1).

- ``sig_bypass``: host-side, ``device_contact: none`` install-rail
  FLASHABILITY table (R11-8, 2026-05-21) — the binary-confirmed successor
  to ``sig_bypass_matrix``. Given a detected ``(board_class, model,
  firmware date / build-string)`` it returns a ``FlashVerdict`` of
  ``FLASHABLE`` / ``CONDITIONAL`` / ``RAIL_SHIFT`` / ``RSA_WALL`` /
  ``UNKNOWN_NEEDS_HARDWARE`` over the full 14-row generation/rail table, so
  ``dcent install`` can either start the right rail or REDIRECT to a
  different rail (SD/NAND) before touching live hardware. Its
  ``classify_sig_bypass`` is re-exported here as
  ``classify_install_rail_sig_bypass`` to avoid clobbering the
  web-method classifier of the same name in ``sig_bypass_matrix``.
  ``install_rail_preflight_checks`` is advisory-only (never returns a
  BLOCKER); the core installer separately hard-gates supported destructive
  stock routes on the same verdicts. Source table:
  research/security/2026-05-21-bitmain-signature-bypass-version-table.md.

The historical ``dcent_toolbox.core.preflight`` module remains the home
of the live SSH-probed identity gates (fw=0x86 generic detection,
EEPROM header check, etc.). This package is a separate, host-only
layer that runs earlier.
"""

from __future__ import annotations

from .hashcore_root import HASHCORE_ROOT_HASH_PREFIX, detect_hashcore_root_hash
from .retired import (
    RETIRED_MACS,
    RetirementInfo,
    canonicalize_mac,
    check_retired,
)
from .secure_boot_blob import (
    SECURE_BOOT_SET_BLOCKLIST_SHA256,
    SECURE_BOOT_SET_SIZE_BYTES,
    detect_secure_boot_blob,
)
from .sig_bypass import (
    SIG_BYPASS_TABLE,
    FlashVerdict,
    SigBypassCell,
    SigBypassResult,
    install_rail_preflight_checks,
    parse_fw_build_date,
)
from .sig_bypass import classify_sig_bypass as classify_install_rail_sig_bypass
from .sig_bypass_matrix import (
    BypassMethod,
    BypassVerdict,
    SigBoardClass,
    SigBypassDecision,
    ZynqFwWindow,
    classify_board_class,
    classify_sig_bypass,
    classify_zynq_fw_window,
)
from .sku_psu_compat import (
    IDENTITY_ONLY_SKUS,
    PsuClass,
    SkuClass,
    SkuPsuFacts,
    classify_psu_from_versions,
    classify_sku,
    parse_topol_conf_versions,
    resolve_sku_psu_facts,
    verify_sku_psu_compatibility,
)
from .vnish_iocs import (
    ATLAS_KEY_FRAGMENT,
    HOTELFEE_RELATIVE_PATH,
    detect_atlas_key,
    detect_hotelfee,
)
from .pic_preflight import (
    PIC16F1704_RESET_VECTOR_PREFIX,
    check_pic16f1704_reset_vector,
)
from .eeprom_preflight import (
    EEPROM_DUMP_TEMPLATE,
    check_eeprom_identity_not_template,
    is_eeprom_dump_template,
)

__all__ = [
    # retired
    "RETIRED_MACS",
    "RetirementInfo",
    "canonicalize_mac",
    "check_retired",
    # vnish_iocs
    "ATLAS_KEY_FRAGMENT",
    "HOTELFEE_RELATIVE_PATH",
    "detect_atlas_key",
    "detect_hotelfee",
    # hashcore_root
    "HASHCORE_ROOT_HASH_PREFIX",
    "detect_hashcore_root_hash",
    # secure_boot_blob
    "SECURE_BOOT_SET_BLOCKLIST_SHA256",
    "SECURE_BOOT_SET_SIZE_BYTES",
    "detect_secure_boot_blob",
    # sig_bypass_matrix
    "BypassMethod",
    "BypassVerdict",
    "SigBoardClass",
    "SigBypassDecision",
    "ZynqFwWindow",
    "classify_board_class",
    "classify_sig_bypass",
    "classify_zynq_fw_window",
    # sig_bypass (R11-8 install-rail flashability)
    "SIG_BYPASS_TABLE",
    "FlashVerdict",
    "SigBypassCell",
    "SigBypassResult",
    "classify_install_rail_sig_bypass",
    "install_rail_preflight_checks",
    "parse_fw_build_date",
    # sku_psu_compat
    "IDENTITY_ONLY_SKUS",
    "PsuClass",
    "SkuClass",
    "SkuPsuFacts",
    "classify_psu_from_versions",
    "classify_sku",
    "parse_topol_conf_versions",
    "resolve_sku_psu_facts",
    "verify_sku_psu_compatibility",
    # pic_preflight (A07)
    "PIC16F1704_RESET_VECTOR_PREFIX",
    "check_pic16f1704_reset_vector",
    # eeprom_preflight (A08)
    "EEPROM_DUMP_TEMPLATE",
    "check_eeprom_identity_not_template",
    "is_eeprom_dump_template",
]
