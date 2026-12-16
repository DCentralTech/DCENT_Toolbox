# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Central miner model — flows through the entire system."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class MinerMake(str, Enum):
    """Miner manufacturer."""
    BITMAIN = "bitmain"
    MICROBT = "microbt"
    CANAAN = "canaan"
    BITAXE = "bitaxe"
    UNKNOWN = "unknown"


class FirmwareType(str, Enum):
    """Detected firmware type."""
    STOCK_BITMAIN = "stock"
    BRAIINSOS = "braiinsos"
    VNISH = "vnish"
    DCENTOS = "dcentos"
    LUXOS = "luxos"
    STOCK_WHATSMINER = "stock_whatsminer"
    STOCK_CANAAN = "stock_canaan"
    BITAXE = "bitaxe"
    # ePIC UMC OS — third-party firmware on Bitmain (Antminer) control boards,
    # same three carriers we support (Xilinx / BeagleBone / Amlogic).
    #
    # DETECT_ONLY. This label exists so an ePIC unit is *identified* instead of
    # falling through to UNKNOWN; it deliberately has NO install route. Their
    # NAND geometry is their own (a RAM initramfs FIT on Xilinx, one rewritten
    # region, no A/B) and no ePIC unit's `/proc/mtd` has ever been read, so a
    # migration route would be a brick vector. Install authority comes from an
    # explicit `InstallSupportFact` allowlist keyed on `source_firmware`; with
    # no fact for this value the planner finds no route and refuses. Do not add
    # one without a real partition map read off a live unit.
    DIRTY_OS = "dirtyos"
    AWESOME = "awesome"
    EPIC_UMCOS = "epic_umcos"
    UNKNOWN = "unknown"


def platform_family_for_firmware(firmware: FirmwareType | str) -> str:
    """Return the canonical platform family string for a firmware label."""
    if isinstance(firmware, FirmwareType):
        key = firmware.value
    else:
        key = firmware or "unknown"

    family_map = {
        "stock": "stock-bitmain",
        "braiinsos": "braiinsos",
        "vnish": "vnish",
        "dcentos": "dcent_os",
        "luxos": "luxos",
        "stock_whatsminer": "stock-whatsminer",
        "stock_canaan": "stock-canaan",
        "bitaxe": "bitaxe",
        "epic_umcos": "epic-umcos",
        "unknown": "unknown",
    }
    return family_map.get(key, key)


class MinerStatus:
    """Live miner status from API/SSH."""

    def __init__(
        self,
        hashrate_ghs: float = 0.0,
        accepted: int = 0,
        rejected: int = 0,
        hw_errors: int = 0,
        uptime: int = 0,
        temps: list[float] | None = None,
        fan_speeds: list[int] | None = None,
        power_w: float = 0.0,
    ):
        self.hashrate_ghs = hashrate_ghs
        self.accepted = accepted
        self.rejected = rejected
        self.hw_errors = hw_errors
        self.uptime = uptime
        self.temps = temps or []
        self.fan_speeds = fan_speeds or []
        self.power_w = power_w

    def to_dict(self) -> dict:
        return {
            "hashrate_ghs": self.hashrate_ghs,
            "accepted": self.accepted,
            "rejected": self.rejected,
            "hw_errors": self.hw_errors,
            "uptime": self.uptime,
            "temps": self.temps,
            "fan_speeds": self.fan_speeds,
            "power_w": self.power_w,
        }


@dataclass
class PlatformProfile:
    """Best-effort platform facts used for planning and mixed-fleet output."""

    firmware_family: str = "unknown"
    firmware_variant: str = ""
    board_family: str = "unknown"
    board_target: str = "unknown"
    #: The hash ASIC (e.g. "BM1370"), when identifiable — from a device-reported
    #: ASICModel or resolved from the board catalog for a single-chip target.
    #: Empty when unknown or ambiguous (a multi-chip generation is NOT guessed).
    asic: str = ""
    transports: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=lambda: ["detect"])
    detection_confidence: str = "low"
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "firmware_family": self.firmware_family,
            "firmware_variant": self.firmware_variant,
            "board_family": self.board_family,
            "board_target": self.board_target,
            "asic": self.asic,
            "transports": list(self.transports),
            "capabilities": list(self.capabilities),
            "detection_confidence": self.detection_confidence,
            "evidence": list(self.evidence),
        }


POOL_PASSWORD_REDACTION_MARKER = "***"


@dataclass
class PoolConfig:
    """Mining pool configuration."""
    url: str = ""
    worker: str = ""
    password: str = ""

    def to_dict(self) -> dict:
        return {"url": self.url, "worker": self.worker, "password": self.password}


@dataclass
class Miner:
    """Central miner model — all commands operate on this."""
    ip: str
    make: MinerMake = MinerMake.UNKNOWN
    model: str = ""
    firmware: FirmwareType = FirmwareType.UNKNOWN
    firmware_version: str = ""
    ports_open: list[int] = field(default_factory=list)
    credentials: Optional[tuple[str, str]] = field(default=None, repr=False)
    owner_password: str = field(default="", repr=False)
    session_token: str = field(default="", repr=False)
    status: Optional[MinerStatus] = None
    pools: list[PoolConfig] = field(default_factory=list)
    boards: list[dict] = field(default_factory=list)
    hostname: str = ""
    mac: str = ""
    platform: PlatformProfile = field(default_factory=PlatformProfile)
    # True only when a positive miner signal fired (HTTP miner signature,
    # stock-Bitmain digest challenge, CGMiner API on 4028, or an
    # authenticated SSH firmware probe). A bare open port is NOT a miner —
    # routers / NAS / printers also listen on 80/22. Discovery filters on
    # this so non-miners stop showing up as "Bitmain" rows.
    confirmed_miner: bool = False
    # Independent, successfully authenticated transports. Keep credentials
    # as the legacy last-success tuple for existing SSH callers; discovering
    # a stock miner's non-root SSH account must not lose its HTTP login.
    http_credentials: Optional[tuple[str, str]] = field(default=None, repr=False)
    ssh_credentials: Optional[tuple[str, str]] = field(default=None, repr=False)

    # Independent answers from the current discovery pass, before later
    # protocols or port heuristics replace the displayed firmware.
    origin_observations: dict[str, str] = field(default_factory=dict)

    def observe_firmware(self, surface: str, firmware: FirmwareType) -> None:
        self.origin_observations[surface] = firmware.value
        if firmware != FirmwareType.UNKNOWN:
            self.firmware = firmware

    @property
    def has_http(self) -> bool:
        return 80 in self.ports_open

    @property
    def has_ssh(self) -> bool:
        return 22 in self.ports_open

    @property
    def has_api(self) -> bool:
        return 4028 in self.ports_open

    def to_dict(self) -> dict:
        platform = self.platform.to_dict()
        if platform["firmware_family"] == "unknown" and self.firmware != FirmwareType.UNKNOWN:
            platform["firmware_family"] = platform_family_for_firmware(self.firmware)
        if not platform["firmware_variant"] and self.firmware_version:
            platform["firmware_variant"] = self.firmware_version
        if platform["board_family"] == "unknown" and self.firmware == FirmwareType.BITAXE:
            platform["board_family"] = "esp32-bitaxe"
        # Marketing model is not a control board. Leave unknown/empty.

        return {
            "ip": self.ip,
            "make": self.make.value,
            "model": self.model,
            "firmware": self.firmware.value,
            "origin_observations": dict(self.origin_observations),
            "firmware_version": self.firmware_version,
            "ports_open": self.ports_open,
            "hostname": self.hostname,
            "mac": self.mac,
            "status": self.status.to_dict() if self.status else None,
            "pools": [p.to_dict() for p in self.pools],
            "boards": self.boards,
            "platform": platform,
        }
