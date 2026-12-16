# SPDX-License-Identifier: GPL-3.0-only
"""Independent current BM1398 SD layouts, without historical root admission.

No producer code or historical daemon/root pin is imported. The full current
reader independently verifies signatures, boot components and filesystems.
"""
import uuid

TARGETS = frozenset({"am2-s19", "am2-t19", "am2-s19a", "am2-s19plus"})
BM1397_COMPACT_TARGETS = frozenset({"am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus"})
BM1397_COMPACT_IMAGE_BYTES = 127_926_272
# Independent captured AM2 root-payload budget; never a NAND write admission.
BM1398_ROOTFS_MAX_BYTES = 22728704

# Independent expectations for current image contents, including existing S19 Pro.
# These are release defaults, not measured hardware identity or tuning authority.
BM1398_DEFAULTS = {
    "am2-s19pro": ("s19pro", 114, 500, 12800, 15200),
    "am2-s19": ("s19", 76, 650, 13800, 13800),
    "am2-t19": ("t19", 76, 550, 14200, 14200),
    "am2-s19a": ("s19a", 72, 660, 12800, 12800),
    "am2-s19plus": ("s19plus", 80, 645, 14000, 14000),
}


def validate_bm1398_config(target: str, config: dict, *, mining_enabled: bool = False) -> None:
    """Check the final signed root's exact BM1398 profile independently."""
    if target not in BM1398_DEFAULTS:
        raise ValueError("exact current BM1398 config target required")
    model, chips, frequency, native_rail, psu_metadata = BM1398_DEFAULTS[target]
    sections = {
        "mining": {
            "model": model, "serial_chip_type": "BM1398", "serial_chip_count": chips,
            "frequency_mhz": frequency, "voltage_mv": native_rail, "enabled": mining_enabled,
            "passthrough": False, "am2_pll_ramp": False, "am2_no_nonce_timeout_s": 90,
            "skip_fifo_reset": False, "skip_board_temp": False, "version_rolling": False,
            "serial_device": "/dev/ttyS1", "fpga_chain_base": "0x43C00000", "fpga_chain_id": 1,
        },
        "pool": {"url": "", "worker": "", "protocol": "sv1"},
        "power": {"psu_bypass": False},
        "power.psu_override": {"enabled": False},
        "psu": {
            # S19 Pro's generic field is not its native PIC-owner rail value.
            "voltage_mv": psu_metadata, "watchdog_enabled": True, "heartbeat_hz": 1,
            "i2c_address": 16, "transport": "gpio_bitbang", "pwr_control_gpio": "gpio:907",
        },
        "watchdog": {"enabled": True, "kick_interval_s": 5},
        "thermal": {
            "target_temp_c": 60, "hot_temp_c": 70, "dangerous_temp_c": 80,
            "fan_min_pwm": 10, "fan_max_pwm": 30,
        },
        "thermal.supervisor": {"enabled": True, "min_fans": 3},
        "autotuner": {"enabled": False},
        "hash_on_disconnect": {"enabled": False},
        "mode": {"active": "standard"},
        "api": {"http_port": 8080, "cgminer_bind_lan": True,
                "cgminer_lan_writes": False, "metrics_require_auth": True},
    }
    for path, fields in sections.items():
        section = config
        for name in path.split("."):
            section = section.get(name) if isinstance(section, dict) else None
        if not isinstance(section, dict):
            raise ValueError(f"BM1398 {target} config section missing: {path}")
        for name, expected in fields.items():
            observed = section.get(name)
            if type(observed) is not type(expected) or observed != expected:
                raise ValueError(f"BM1398 {target} config differs: {path}.{name}")


def geometry(target: str) -> dict:
    if target not in TARGETS:
        raise ValueError("exact current BM1398 SD target required")
    return {
        "am1": False,
        "partitions": [(2048, 196608, 0x0c), (198656, 98304, 0x83), (296960, 131072, 0x83)],
        "data_uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://d-cent.local/native-sd/v1/" + target)),
        "image_bytes": 219152384, "data_offset": 152043520,
    }


def compact_bm1397_geometry(target: str) -> dict:
    if target not in BM1397_COMPACT_TARGETS:
        raise ValueError("exact compact BM1397 SD target required")
    return {
        "am1": False,
        "partitions": [(2048, 67584, 0x0C), (69632, 49152, 0x83), (118784, 131072, 0x83)],
        "data_uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, "https://d-cent.local/native-sd/v1/" + target)),
        "image_bytes": BM1397_COMPACT_IMAGE_BYTES, "data_offset": 60_817_408,
    }
