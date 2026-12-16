# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Exact current S9/S9i/S9j legacy boot tuple using the native .bit loader.

The retained 2014.01 U-Boot distinguishes raw `load` from container `loadb`.
Current media carries the complete 118-byte .bit header, so its independently
pinned uEnv selects loadb. Historical native30 bytes stay in their own reader.
This byte contract does not establish FPGA configuration or physical boot.
"""
from __future__ import annotations

import hashlib
from types import MappingProxyType
import uuid

TARGETS = frozenset({"am1-s9", "am1-s9i", "am1-s9j"})
GENERIC_TARGETS = frozenset({"am1-s9"})
BOOT_PROFILE = "am1-s9-2014.01-bit-container/v1"
BOOT_PINS = MappingProxyType({
    "BOOT.BIN": (2559264, "4004015bba6ff3d64c7626d3be2e24bf4486fe4bad1261be7b880ca6ef693e1c"),
    "devicetree.dtb": (16384, "c500204acdf9bc53b0062276f9bc25b5ccd6d568d032419979af89426a11fea7"),
    "system.bit": (2083858, "980532de5eb666508dafb111466f30169a70b8b6ea662bdda61e17dbd55a4421"),
    "uImage": (2825968, "cf774dde04986577dbe731c3729b27b93f49719caea928f68f94de8e9d96e3dc"),
    "uEnv.txt": (581, "16fbd56403a7c12294a081caaf11603457de2c995ce751cbf5f0cb8f973e6e88"),
})
# The published 0.9.0 S9i/S9j pair feeds the same wrapped bitstream to
# raw FPGA load. The exact loader rejects its header before configuration.
PUBLISHED_RAW_LOAD_ENVIRONMENT = (580, "2c445e07bde6cc9e0094060d37ab5761cfc988d89682549ded4d9fc887fc2d01")


def geometry(target: str) -> dict:
    """Independent current generic S9 layout; historical seven stay frozen."""
    if target not in GENERIC_TARGETS:
        raise ValueError("exact current generic S9 target required")
    return {"am1": True, "partitions": [(2048, 196608, 0x0c), (198656, 131072, 0x83)],
            "data_uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://d-cent.local/native-sd/v1/" + target)),
            "image_bytes": 161 * 1024**2, "data_offset": 97 * 1024**2}


def validate_s9_config(config: dict, *, mining_enabled: bool = True) -> None:
    """Independently bind generic S9 identity and native idle defaults."""
    expected = {"mining": {"model": "s9", "serial_chip_type": "BM1387", "serial_chip_count": 63,
                           "enabled": mining_enabled, "passthrough": False, "frequency_mhz": 500, "voltage_mv": 9100},
                "pool": {"url": "", "worker": ""}, "thermal": {"fan_max_pwm": 30},
                "autotuner": {"enabled": False},
                "api": {"http_port": 8080, "cgminer_bind_lan": True, "cgminer_lan_writes": False,
                        "metrics_require_auth": True}}
    for section, fields in expected.items():
        values = config.get(section) if isinstance(config, dict) else None
        if not isinstance(values, dict):
            raise ValueError("exact current S9 config section required: " + section)
        for name, wanted in fields.items():
            value = values.get(name)
            if type(value) is not type(wanted) or value != wanted:
                raise ValueError("exact current S9 idle default differs: " + section + "." + name)


def check_boot_assets(target: str, boot: dict[str, bytes], *, historical_recovery: bool = False) -> None:
    """Verify static current bytes; the caller separately checks its ramdisk."""
    if target not in TARGETS:
        raise ValueError("exact current AM1 native target required")
    for name, expected in BOOT_PINS.items():
        raw = boot.get(name)
        actual = (len(raw), hashlib.sha256(raw).hexdigest()) if type(raw) is bytes else None
        if name == "uEnv.txt" and target in ("am1-s9i", "am1-s9j") and actual == PUBLISHED_RAW_LOAD_ENVIRONMENT:
            if historical_recovery:
                continue
            raise ValueError("Invalid bit-container boot command in uEnv.txt. This S9i/S9j image uses raw fpga load. "
                             "Select a signed image with the corrected fpga loadb boot environment.")
        if actual != expected:
            raise ValueError("exact current AM1 bit-container boot component differs: " + name)
