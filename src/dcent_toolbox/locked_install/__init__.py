# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Locked-stock install vectors — per-control-board planners + command builders.

Wave-3 "Locked-Install Foundation" (per WAVE1-DISCOVERY-SYNTHESIS.md §6). These
modules turn the per-board LOCKED-stock install strategy into *real,
unit-testable orchestration and command-construction logic* — NOT empty stubs —
while keeping a hard, explicit boundary at live-hardware execution.

Three board classes, three vectors:

  * :mod:`amlogic_otg_unlock`  — A113D (Mar-2024+ firmware lock) USB-OTG
    downgrade-unlock to a pre-lock eMMC/recovery image, then chain into the
    existing ``AMLOGIC_ROOTFS_WINDOW`` writer.
  * :mod:`uboot_console`       — AM335x BeagleBone (BB18) U-Boot UART
    serial-console interrupt + ``fw_setenv`` env-flip + ``tftpboot``/``bootm``
    boot-without-flash. Also the universal bricked-board rescue.
  * :mod:`zynq_unlock_state`   — Zynq C55/C71 (Jul-2019+ signed) web-bypass
    state assessor: runme.sh patcher + VNish Unlocker2 .NET IV-derivation gap +
    ``network_diag.cgi`` ping-injection RCE — what is PROVEN vs evidence-gap.

SAFETY + HONESTY CONTRACT (load-bearing — see module docstrings):
  - Every vector here is DESTRUCTIVE (reverts firmware, unlocks, flashes).
  - Planners default to PLAN / dry-run; execution requires an explicit
    operator ``--yes`` / ``confirm=True`` acknowledgement.
  - The proof-ladder truth vocabulary is emitted verbatim
    (``dry_run_ready`` / ``confirmation_required`` / ``upload_accepted`` /
    ``device_online_after_upload`` / ``rollback_committed`` / ...).
  - NOTHING here contacts a live miner, opens a real serial port, or drives
    a real USB burn by itself. The functions BUILD the command/plan and stop
    at the ``LIVE EXECUTION BOUNDARY`` marker. Live drivers are a separate,
    operator-authorized step that has not landed.

D-Central Technologies, 2026 — Wave-3 locked-install foundation.
"""

from __future__ import annotations

# Shared proof-ladder vocabulary (mirrors cli/commands/unlock.py + install.py so
# the locked-install vectors speak the exact same truth language the rest of the
# toolbox already audits for in tests/test_proof_vocabulary.py).
PROOF_DRY_RUN_READY = "dry_run_ready"
PROOF_CONFIRMATION_REQUIRED = "confirmation_required"
PROOF_PLAN_ONLY = "plan_only"
PROOF_UPLOAD_ACCEPTED = "upload_accepted"
PROOF_DEVICE_ONLINE_AFTER_UPLOAD = "device_online_after_upload"
PROOF_ROLLBACK_COMMITTED = "rollback_committed"
PROOF_EVIDENCE_GAP = "evidence_gap"
PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
PROOF_BLOCKED = "blocked"

# The single marker every live driver must sit behind. Tests assert that no
# function in this package crosses it without an explicit confirm gate.
LIVE_EXECUTION_BOUNDARY = "LIVE_EXECUTION_BOUNDARY"

__all__ = [
    "PROOF_DRY_RUN_READY",
    "PROOF_CONFIRMATION_REQUIRED",
    "PROOF_PLAN_ONLY",
    "PROOF_UPLOAD_ACCEPTED",
    "PROOF_DEVICE_ONLINE_AFTER_UPLOAD",
    "PROOF_ROLLBACK_COMMITTED",
    "PROOF_EVIDENCE_GAP",
    "PROOF_NOT_TARGET_CONTACTED",
    "PROOF_BLOCKED",
    "LIVE_EXECUTION_BOUNDARY",
]
