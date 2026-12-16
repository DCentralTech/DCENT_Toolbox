# SPDX-License-Identifier: GPL-3.0-only
"""Registered userspace candidate packagers across all 12 M1 CV1835 selectors.

Registry membership authorizes canonical `dcentos-cv-service/v1` bundle
preparation for an exact (selector, starting_firmware) pair; it grants no
published feed, physical energization, or destructive eMMC boot-chain authority.
"""
from types import MappingProxyType


CHANNELS = ("lab-preview", "experimental")
# All 12 exact M1 CV1835 selectors mapped to their verified starting-firmware
# service origin (BHB42XXX -> vnish-anthillos-1.2.6; BHB56XXX -> awesome-1.2.6).
PRODUCT_ORIGINS = MappingProxyType({
    "cv1835-s19jpro-bhb42601": "vnish-anthillos-1.2.6",
    "cv1835-s19jpro-bhb42621": "vnish-anthillos-1.2.6",
    "cv1835-s19jpro-bhb42641": "vnish-anthillos-1.2.6",
    "cv1835-s19jpro-nopic-bhb42603": "vnish-anthillos-1.2.6",
    "cv1835-s19jpro-nopic-bhb42631": "vnish-anthillos-1.2.6",
    "cv1835-s19jpro-nopic-bhb42651": "vnish-anthillos-1.2.6",
    "cv1835-s19jpro-plus-nopic-bhb42612": "vnish-anthillos-1.2.6",
    "cv1835-s19kpro-nopic-bhb56902": "awesome-1.2.6",
    "cv1835-s19kpro-nopic-bhb56903": "awesome-1.2.6",
    "cv1835-s19kpro-nopic-bhb56907": "awesome-1.2.6",
    "cv1835-s19xp-bhb56801": "awesome-1.2.6",
    "cv1835-s19jxp-bhb56804": "awesome-1.2.6",
})
