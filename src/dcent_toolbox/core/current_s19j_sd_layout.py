# SPDX-License-Identifier: GPL-3.0-only
"""Independent current S19j SD input/layout/config admission; no producer import.

The X19 kernel/FDT are different from the retained S17 tuple. These exact pins
bind local software composition, not BootROM fuse state or physical readiness.
"""
import hashlib
import uuid

from .flat_fat32 import read_flat_fat32
from .uboot_legacy_image import parse_uboot_legacy_image

TARGETS = frozenset({"am2-s19j"})
BOOT_PINS = {
    "boot.bin": (78039, "60a60746f4c92d5493bfb6af36c02e3ac9574c46d5718bcb70106563b8e6c654"),
    "u-boot.img": (572780, "af8a04e7b108f545eb029f97fb810296e05257425dae93657e5c9d6fa5868f6d"),
    "system.bit": (2083859, "4e2f7a0bb5d65b8f7ad43bea1290c8646c5f7b49321c768418bdfdc9e04afe22"),
    "am2-fabric.itb": (2084295, "f95b9bbefa405430fb86484f45507d69480760736750edcea3e408cc5a01e588"),
    "uImage": (2828392, "5d7554f213d4e214f1d1dc9e56e11435106229e824a77f1134da95a1e91cb686"),
    "devicetree.dtb": (16454, "df4d95d1aa81dce246918c31358ac9e698508024f4ce56b940fffd4ed4cc7dc2"),
    "uEnv.txt": (2385, "3e9d2bf7eaab1fb2b18898300a5636ab648725e5c021d3682825985f55d587c1"),
}


def geometry(target: str) -> dict:
    if target not in TARGETS:
        raise ValueError("exact current S19j SD target required")
    return {
        "am1": False, "partitions": [(2048, 196608, 0x0c), (198656, 98304, 0x83), (296960, 131072, 0x83)],
        "data_uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://d-cent.local/native-sd/v1/" + target)),
        "image_bytes": 219152384, "data_offset": 152043520,
    }


def boot_identity(files: dict[str, bytes]) -> None:
    if set(files) != set(BOOT_PINS):
        raise ValueError("complete exact S19j SD boot file set required")
    for name, pin in BOOT_PINS.items():
        raw = files[name]
        if type(raw) is not bytes or (len(raw), hashlib.sha256(raw).hexdigest()) != pin:
            raise ValueError("exact S19j SD boot component differs: " + name)
    kernel = parse_uboot_legacy_image(files["uImage"])
    if (kernel.os_id, kernel.architecture_id, kernel.image_type_id, kernel.compression_id,
            kernel.timestamp, kernel.load_address, kernel.entry_address) != (5, 2, 2, 0, 1700000000, 0x8000, 0x8000):
        raise ValueError("exact X19 ARM kernel ABI required")
    if hashlib.sha256(kernel.payload).hexdigest() != "5661c5bbcc26b18a5add74101e5b52754f6a6c43674f3adfdecb1ab2ac390956":
        raise ValueError("exact X19 zImage required")


def read_boot(raw: bytes) -> dict[str, bytes]:
    files = read_flat_fat32(raw, label="DCENTOS", limits={name: value[0] for name, value in BOOT_PINS.items()})
    boot_identity(files)
    return files


def validate_config(config: dict, *, mining_enabled: bool = False) -> None:
    """Independently require idle BM1362 defaults, with no inferred lab unit bypass."""
    sections = {
        "mining": {"enabled": mining_enabled, "model": "s19jpro", "serial_chip_type": "BM1362", "serial_chip_count": 126,
                   "am2_boot_origin": "native_cold", "frequency_mhz": 525, "voltage_mv": 13700,
                   "passthrough": False, "am2_pll_ramp": False, "am2_no_nonce_timeout_s": 90,
                   "skip_fifo_reset": False, "skip_board_temp": False, "version_rolling": True,
                   "serial_device": "/dev/ttyS1", "fpga_chain_base": "0x43C00000", "fpga_chain_id": 1},
        "pool": {"url": "", "worker": "", "protocol": "sv1"},
        "power": {"psu_bypass": False}, "power.psu_override": {"enabled": False},
        "psu": {"voltage_mv": 15200, "heartbeat_hz": 1, "watchdog_enabled": True,
                "i2c_address": 16, "transport": "gpio_bitbang", "pwr_control_gpio": "gpio:907"},
        "watchdog": {"enabled": True, "kick_interval_s": 5},
        "thermal": {"target_temp_c": 60, "hot_temp_c": 70, "dangerous_temp_c": 80,
                    "fan_min_pwm": 10, "fan_max_pwm": 30, "fan_idle_pwm": 10},
        "thermal.supervisor": {"enabled": True, "min_fans": 3},
        "autotuner": {"enabled": False}, "hash_on_disconnect": {"enabled": False}, "mode": {"active": "standard"},
        "api": {"http_port": 8080, "cgminer_bind_lan": True, "cgminer_lan_writes": False, "metrics_require_auth": True},
    }
    for path, fields in sections.items():
        section = config
        for name in path.split("."):
            section = section.get(name) if isinstance(section, dict) else None
        if not isinstance(section, dict):
            raise ValueError("S19j SD configuration section missing: " + path)  # noqa: TRY004 - malformed media schema
        for name, expected in fields.items():
            actual = section.get(name)
            if type(actual) is not type(expected) or actual != expected:
                raise ValueError("exact S19j SD configuration differs: " + path + "." + name)
