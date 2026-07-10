"""Regression pins for the multi-vendor enum members + platform-family map.

The Canaan/Avalon (STOCK_CANAAN / CANAAN) and MicroBT/WhatsMiner
(STOCK_WHATSMINER / MICROBT) enum members are load-bearing for the
multi-vendor discovery branches in detector.py / scanner.py. Removing any
of them (or breaking the platform-family mapping) silently re-introduces
the Bitmain-biased mis-route these tests guard against.
"""

from dcent_toolbox.core.miner import (
    FirmwareType,
    MinerMake,
    platform_family_for_firmware,
)


def test_miner_make_has_all_vendor_members():
    assert MinerMake.BITMAIN.value == "bitmain"
    assert MinerMake.MICROBT.value == "microbt"
    assert MinerMake.CANAAN.value == "canaan"
    assert MinerMake.BITAXE.value == "bitaxe"
    assert MinerMake.UNKNOWN.value == "unknown"


def test_firmware_type_has_canaan_and_whatsminer():
    assert FirmwareType.STOCK_CANAAN.value == "stock_canaan"
    assert FirmwareType.STOCK_WHATSMINER.value == "stock_whatsminer"
    # The pre-existing members must remain intact (no regression).
    assert FirmwareType.STOCK_BITMAIN.value == "stock"
    assert FirmwareType.UNKNOWN.value == "unknown"


def test_platform_family_maps_canaan_and_whatsminer():
    assert platform_family_for_firmware(FirmwareType.STOCK_CANAAN) == "stock-canaan"
    assert platform_family_for_firmware(FirmwareType.STOCK_WHATSMINER) == "stock-whatsminer"
    # String passthrough form (used by serialised platform profiles).
    assert platform_family_for_firmware("stock_canaan") == "stock-canaan"
    assert platform_family_for_firmware("stock_whatsminer") == "stock-whatsminer"


def test_canaan_and_microbt_are_distinct_from_bitmain():
    assert MinerMake.CANAAN != MinerMake.BITMAIN
    assert MinerMake.MICROBT != MinerMake.BITMAIN
    assert FirmwareType.STOCK_CANAAN != FirmwareType.STOCK_BITMAIN
    assert FirmwareType.STOCK_WHATSMINER != FirmwareType.STOCK_BITMAIN
