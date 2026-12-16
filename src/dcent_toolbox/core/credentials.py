# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Credential cycling for miner authentication."""

from __future__ import annotations

from dcent_toolbox.core.miner import FirmwareType


# Default credentials by firmware type (ordered by likelihood)
#
# Stock Bitmain BB-platform (S19j Pro Dec 2022 confirmed 2026-04-29 on lab unit):
#   root has /bin/false + dropbear `-w` flag → root SSH login is BLOCKED.
#   The working SSH credential is `miner:miner` (UID 1000, /bin/sh, group admin).
#   HTTP digest still uses `root:root` (separate auth surface, /etc/lighttpd-htdigest.user).
#
# So for SSH we lead with miner:miner; for HTTP digest the password_crack module
# tries root:root first via its own list.
FIRMWARE_CREDENTIALS: dict[FirmwareType, list[tuple[str, str]]] = {
    FirmwareType.STOCK_BITMAIN: [
        ("miner", "miner"),  # Stock BB-platform default — confirmed Dec 2022 firmware
        ("root", "root"),    # Older Bitmain (Zynq pre-2022) + HTTP digest fallback
        ("root", "admin"),
    ],
    FirmwareType.VNISH: [("root", "admin"), ("root", "root")],
    FirmwareType.BRAIINSOS: [("root", ""), ("root", "root")],
    FirmwareType.DCENTOS: [("root", "dcentral"), ("root", "")],
    FirmwareType.LUXOS: [("root", "root"), ("root", "")],
    FirmwareType.STOCK_WHATSMINER: [("admin", "admin")],
    FirmwareType.BITAXE: [],  # No SSH, REST only
}

# Universal credential list — tried when firmware type unknown.
# Ordering reflects empirical hit rate across our fleet + lab test units.
ALL_CREDENTIALS: list[tuple[str, str]] = [
    ("miner", "miner"),    # Stock Bitmain BB (root has /bin/false; non-root miner user)
    ("root", ""),          # BraiinsOS
    ("root", "dcentral"),  # DCENTos
    ("root", "admin"),     # VNish / Stock (old)
    ("root", "root"),      # Stock Bitmain Zynq + web digest realm
    ("admin", "admin"),    # WhatsMiner
]


def get_credentials(
    firmware: FirmwareType | None = None,
    password: str | None = None,
    extra_creds: list[tuple[str, str]] | None = None,
) -> list[tuple[str, str]]:
    """Get ordered credential list for a firmware type.

    If password is provided, it's prepended as ("root", password). Stock
    Bitmain and not-yet-identified miners also try the documented "miner"
    account with that password: several stock images disable root SSH.
    ``extra_creds`` (e.g. image-derived provisioned accounts from
    ``unlocks.provisioned_accounts.ProvisionedAccountReport.to_credentials``)
    are tried next, before the firmware-specific and universal defaults — a
    provisioned account read out of the actual firmware image beats a guess.
    If firmware type is known, firmware-specific creds come first of the
    defaults. Falls back to universal list. Order is preserved and the result
    is de-duplicated.
    """
    creds: list[tuple[str, str]] = []

    def _add(cred: tuple[str, str]) -> None:
        if cred not in creds:
            creds.append(cred)

    # User-supplied password first
    if password is not None:
        _add(("root", password))
        if firmware in (None, FirmwareType.UNKNOWN, FirmwareType.STOCK_BITMAIN):
            _add(("miner", password))

    # Image-derived provisioned accounts next (highest-signal after an explicit
    # operator password: these were read out of the model's own firmware image).
    if extra_creds:
        for cred in extra_creds:
            _add(cred)

    # Firmware-specific credentials
    if firmware and firmware in FIRMWARE_CREDENTIALS:
        for cred in FIRMWARE_CREDENTIALS[firmware]:
            _add(cred)

    # Universal fallback
    for cred in ALL_CREDENTIALS:
        _add(cred)

    return creds
