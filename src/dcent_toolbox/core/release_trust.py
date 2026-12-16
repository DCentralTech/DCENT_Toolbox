"""Generated from dcentos/scripts/release_key_registry.json.

DO NOT HAND-EDIT: regenerate with
python3 dcentos/scripts/generate_release_trust.py --write
and verify with ``--check``. Dependency-free for installed wheels.
"""
from __future__ import annotations

CURRENT_RELEASE_PUBKEY_HEX: str = '131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec'
CURRENT_RELEASE_PUBKEY_DER_SHA256: str = '2bf0da8301d883f05d6964435feb720b8bda97021eeac0146ba3fdba09743336'
CURRENT_RELEASE_PUBKEY_PEM_SHA256: str = 'e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3'
DEVICE_ANCHOR_PUBKEY_HEXES: tuple[str, ...] = ('131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec',)
HOST_VERIFY_PUBKEY_HEXES: tuple[str, ...] = ('131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec', '26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83')
HISTORICAL_XIL_PUBKEY_HEX: str = '26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83'
HISTORICAL_XIL_PUBKEY_DER_SHA256: str = '644c88278dd712e273abf5b53ba6548ef8f7e9a943d4af55b88fba26835c4908'
HISTORICAL_XIL_PUBKEY_PEM_SHA256: str = '9bc29b603d392bb8589a8835f76d3b717e2d91d6615ed0cd542872b49b2244b4'
REVOKED_KEY_IDS: tuple[str, ...] = ()
REVOKED_RELEASES: tuple[str, ...] = ()

# Compatibility aliases consumed by dcent_toolbox.core.install_package.
DEFAULT_RELEASE_PUBKEY_HEX: str = CURRENT_RELEASE_PUBKEY_HEX
DEFAULT_RELEASE_PUBKEY_HEXES: tuple[str, ...] = HOST_VERIFY_PUBKEY_HEXES
