# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Plan-only install adapter for Bitmain BB units.

A09 (goldmine s6-IC-3): uImage magic validation is part of this module.
Every BB/AM335x SD image build MUST carry magic 0x27053956; the upstream
u-boot default 0x27051956 causes a hard brick at ``bootm`` on the Bitmain
S19j Pro BeagleBone control board.
"""

from __future__ import annotations

import struct

from dcent_toolbox.core.preflight import PreflightCheck, Severity

from .common import (
    CommandPlan,
    contains_forbidden_stock_artifact,
    forbidden_artifact_names,
)

# ---------------------------------------------------------------------------
# A09 — BeagleBone uImage magic constants
#
# Source: goldmine finding s6-IC-3. The Bitmain S19j Pro BeagleBone AM335x
# SD images carry 0x27053956, NOT the upstream u-boot default 0x27051956.
# The two values differ only in the high byte of the third short-word.
# Flashing an upstream uImage (wrong magic) causes a hard brick at bootm:
# the BB board bootloader will reject any image whose first 4 bytes do not
# match 0x27053956. This is the single highest brick-risk in the BB install
# path — validate read-only before ANY flash operation.
# ---------------------------------------------------------------------------

#: Correct Bitmain AM335x / S19j Pro BeagleBone uImage magic.
BB_UIMAGE_MAGIC: int = 0x27053956

#: Upstream Linux/u-boot uImage magic — WRONG for the Bitmain BB path.
UPSTREAM_UIMAGE_MAGIC: int = 0x27051956

_UIMAGE_MAGIC_SIZE: int = 4  # first 4 bytes of the uImage header


def validate_bb_uimage_magic(data: bytes) -> PreflightCheck:
    """Validate that *data* begins with the correct BeagleBone uImage magic.

    Reads only the first 4 bytes (the u-boot ``image_magic`` field in
    ``image_header``). Returns :data:`Severity.BLOCKER` on mismatch and
    :data:`Severity.INFO` on a clean match.  The check is purely read-only
    — no writes, no flash operations.

    Args:
        data: Raw bytes of a candidate uImage file (or a prefix thereof;
              at least 4 bytes required).

    Returns:
        A :class:`~dcent_toolbox.core.preflight.PreflightCheck` with
        severity BLOCKER (mismatch) or INFO (pass).
    """
    if len(data) < _UIMAGE_MAGIC_SIZE:
        return PreflightCheck(
            Severity.BLOCKER,
            "A09: uImage too short to read magic",
            (
                f"Expected at least {_UIMAGE_MAGIC_SIZE} bytes; "
                f"got {len(data)}. Cannot validate BB uImage magic."
            ),
        )

    (magic,) = struct.unpack(">I", data[:_UIMAGE_MAGIC_SIZE])

    if magic == BB_UIMAGE_MAGIC:
        return PreflightCheck(
            Severity.INFO,
            "A09: BB uImage magic OK",
            (
                f"Magic 0x{magic:08X} matches the Bitmain AM335x / S19j Pro "
                "BeagleBone expected value (0x27053956). Safe to flash."
            ),
        )

    hint = ""
    if magic == UPSTREAM_UIMAGE_MAGIC:
        hint = (
            " This is the upstream u-boot default magic (0x27051956) — "
            "a generic ARM image was supplied instead of the Bitmain BB "
            "image. Using it would hard-brick the unit at bootm."
        )

    return PreflightCheck(
        Severity.BLOCKER,
        "A09: BB uImage magic mismatch — BLOCKER",
        (
            f"Magic 0x{magic:08X} does not match the required Bitmain "
            f"AM335x BeagleBone value 0x{BB_UIMAGE_MAGIC:08X}.{hint} "
            "Do not flash this image on a BB/lab unit unit."
        ),
    )


def plan_sd_card_first_boot(image_path: str) -> CommandPlan:
    return CommandPlan(
        name="bitmain-bb-sd-card-first-boot",
        commands=(
            f"dcent sdcard am3-bb-validate {image_path}",
            f"dcent sdcard am3-bb-stage {image_path} --output-dir ./dcentos-am3-bb-s19jpro-stage",
        ),
        notes=(
            f"DCENT_OS payload artifact: {image_path}",
            "This artifact is a rootfs/ramdisk payload, not a standalone bootable disk image.",
            "Add verified AM335x S19j Pro BB boot artifacts before writing physical SD media.",
            "Do not reuse unrelated L3+/D3 AM335x MLO or U-Boot artifacts on the S19j Pro BB lane.",
            "Operator writes the completed SD media and boots the unit from removable media.",
            "No stock CGI daemon, daemonc, updateporc.sh, or NAND write path is used.",
            "Live lab unit accepted-share proof exists; NAND install still requires SD recovery and full backup proof.",
        ),
    )


def plan_luxos_uninstall_then_sd_first_boot(image_path: str, miner_ip: str = "<miner_ip>") -> CommandPlan:
    return CommandPlan(
        name="bitmain-bb-luxos-uninstall-then-sd-card-first-boot",
        commands=(
            f"dcent install {miner_ip} --revert-to-stock",
            "# Confirm stock Bitmain firmware after reboot, then boot the DCENT_OS AM3 BB SD payload.",
        ),
        notes=(
            "LuxOS exposes /uninstall.sh; DCENT_Toolbox maps --revert-to-stock to that script.",
            "After LuxOS uninstall returns the unit to stock Bitmain firmware, use the stock AM3 BB SD-first route.",
            f"DCENT_OS payload artifact: {image_path}",
            "Validate/stage the payload with dcent sdcard am3-bb-validate and am3-bb-stage.",
            "The payload still needs verified S19j Pro BB AM335x boot artifacts before physical SD boot.",
            "No NAND write is planned until SD recovery, full NAND backup, and restore-to-stock are proven.",
        ),
        requires_operator_confirmation=True,
    )


def plan_stock_side_install() -> CommandPlan:
    return CommandPlan(
        name="bitmain-bb-stock-side-install",
        commands=(),
        notes=(
            "Not wired in this static slice.",
            "Stock-side install must not use daemons, daemonc, update-daemon, or updateporc.sh.",
            "Touching dcent install preflight remains blocked pending explicit operator confirmation.",
        ),
        requires_operator_confirmation=True,
    )


def rejects_stock_daemon_route(commands: tuple[str, ...]) -> bool:
    return contains_forbidden_stock_artifact(commands)


def forbidden_install_artifacts() -> tuple[str, ...]:
    return forbidden_artifact_names()
