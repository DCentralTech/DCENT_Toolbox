# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Detection helpers for stock Bitmain BeagleBone platforms."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from .common import BB_BOARD_TARGET, BB_PLATFORM


@dataclass(frozen=True)
class BBTargetProfile:
    platform: str
    board_target: str
    miner_model: str = ""
    kernel: str = ""
    mac: str = ""
    hostname: str = ""
    confidence: str = "low"
    capabilities: tuple[str, ...] = ()


def is_am335x_cpuinfo(cpuinfo: str) -> bool:
    text = cpuinfo.lower()
    return any(
        marker in text
        for marker in (
            "am335",
            "am33xx",
            "ti am33",
            "cortex-a8",
            "beaglebone",
        )
    )


def is_bb_kernel(kernel: str) -> bool:
    text = kernel.lower()
    return "3.8.13" in text or "am33" in text or "am335" in text


def board_target_for_model(model: str) -> str:
    model_l = model.lower()
    if "s19j" in model_l:
        return BB_BOARD_TARGET
    return "am3-bb-generic"


def detect_from_system_info(system_info: Mapping[str, object]) -> BBTargetProfile | None:
    kernel = str(
        system_info.get("system_kernel_version")
        or system_info.get("kernel")
        or system_info.get("kernel_version")
        or ""
    )
    model = str(system_info.get("minertype") or system_info.get("miner_type") or "")
    if not (is_bb_kernel(kernel) or "beaglebone" in model.lower()):
        return None

    return BBTargetProfile(
        platform=BB_PLATFORM,
        board_target=board_target_for_model(model),
        miner_model=model,
        kernel=kernel,
        mac=str(system_info.get("macaddr") or system_info.get("mac") or ""),
        hostname=str(system_info.get("hostname") or ""),
        confidence="high" if is_bb_kernel(kernel) else "medium",
        capabilities=(
            "bb-exec-transfer",
            "stock-bitmain-http",
            "no-sftp-assumed",
        ),
    )


def detect_from_cpuinfo(
    cpuinfo: str,
    *,
    kernel: str = "",
    miner_model: str = "",
) -> BBTargetProfile | None:
    if not (is_am335x_cpuinfo(cpuinfo) or is_bb_kernel(kernel)):
        return None
    return BBTargetProfile(
        platform=BB_PLATFORM,
        board_target=board_target_for_model(miner_model),
        miner_model=miner_model,
        kernel=kernel,
        confidence="medium" if kernel else "low",
        capabilities=("bb-exec-transfer", "am335x"),
    )
