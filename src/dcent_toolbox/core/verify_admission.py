# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed Verify admission for the North Star mining-proof step.

Identity-ambiguous or stock first-install write-blocked units cannot be
certified as DCENT_OS mining-proven. Unique refused T21 / leftover S21
is not a completed install. S19k Pro is never scored against the S21 /
generic Amlogic 80-chip yield floor. T21 is not S21.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

from dcent_toolbox.core.device_capabilities import (
    STATUS_AMBIGUOUS,
    STATUS_INCOMPLETE,
    DeviceCapabilityProfile,
    DeviceObservation,
    build_capability_profile,
)
from dcent_toolbox.core.stock_s19_first_install import (
    WRITE_BLOCK_STATUSES,
    classify_s19_sku,
    first_install_write_block,
    is_stock_first_install_block_sku,
    plan_stock_s19_first_install,
)


VERIFY_STATUS_BLOCKED = "blocked"
VERIFY_STATUS_ADMITTED = "admitted"

_S21_FAMILY_FLOORS = frozenset({"amlogic", "am3-aml"})


def looks_like_s19k(*parts: str) -> bool:
    blob = " ".join(str(p or "") for p in parts).lower()
    tok = re.sub(r"[^a-z0-9]+", "", blob)
    return "s19k" in tok


def looks_like_t21(*parts: str) -> bool:
    blob = " ".join(str(p or "") for p in parts).lower()
    tok = re.sub(r"[^a-z0-9]+", "", blob)
    return "t21" in tok


def looks_like_s21(*parts: str) -> bool:
    blob = " ".join(str(p or "") for p in parts).lower()
    tok = re.sub(r"[^a-z0-9]+", "", blob)
    if "s19k" in tok or "t21" in tok:
        return False
    return bool(re.search(r"s21(?!j)", tok))


@dataclass(frozen=True)
class VerifyAdmission:
    status: str
    mining_proof_allowed: bool
    reason: str
    next_action: str
    sku_class: str = ""
    board_target: str = ""
    yield_floor: Optional[int] = None
    yield_floor_status: str = "unknown"
    execution_allowed: bool = False
    ssh: bool = False
    destructive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "mining_proof_allowed": bool(self.mining_proof_allowed)
            and self.status == VERIFY_STATUS_ADMITTED,
            "reason": self.reason,
            "next_action": self.next_action,
            "sku_class": self.sku_class,
            "board_target": self.board_target,
            "yield_floor": self.yield_floor,
            "yield_floor_status": self.yield_floor_status,
            "execution_allowed": False,
            "ssh": False,
            "destructive": False,
        }


def _blocked(
    reason: str,
    *,
    sku_class: str = "",
    board_target: str = "",
    yield_floor_status: str = "unknown",
    ip: str = "<miner-ip>",
) -> VerifyAdmission:
    return VerifyAdmission(
        status=VERIFY_STATUS_BLOCKED,
        mining_proof_allowed=False,
        reason=reason,
        next_action=f"dcent install {ip} --simple --json",
        sku_class=sku_class,
        board_target=board_target,
        yield_floor=None,
        yield_floor_status=yield_floor_status,
    )


def plan_verify_admission(
    obs: DeviceObservation | None = None,
    *,
    profile: DeviceCapabilityProfile | None = None,
    first_install: dict[str, Any] | None = None,
) -> VerifyAdmission:
    """Decide whether mining-proof may run. Never contacts a miner."""

    if profile is None:
        if obs is None:
            raise ValueError("plan_verify_admission requires observations or a profile")
        profile = build_capability_profile(obs)
    if first_install is None:
        first_install = plan_stock_s19_first_install(obs, profile=profile).to_dict()
    ip = (obs.ip if obs is not None else "") or "<miner-ip>"
    model = profile.model or (obs.model if obs is not None else "") or ""
    sku = classify_s19_sku(model=model, board_target=profile.board_target)
    if looks_like_s19k(model, profile.board_target, profile.board_family):
        sku = sku or "s19k"
    if looks_like_t21(model, profile.board_target) and sku != "s19k":
        sku = sku or "t21"
    if looks_like_s21(model, profile.board_target) and sku not in {"s19k", "t21"}:
        sku = sku or "s21"

    if profile.status in {STATUS_AMBIGUOUS, STATUS_INCOMPLETE}:
        return _blocked(
            "Identity is not unique. Mining-proof cannot certify an "
            "ambiguous or incomplete board as DCENT_OS mining-proven.",
            sku_class=sku,
            board_target=profile.board_target,
            ip=ip,
        )
    fi_status = str((first_install or {}).get("status") or "")
    write_block = first_install_write_block(
        first_install,
        capability=profile.to_dict(),
        board_target=profile.board_target,
    )
    if fi_status in WRITE_BLOCK_STATUSES or (
        write_block
        and is_stock_first_install_block_sku(sku)
        and not looks_like_s19k(model, profile.board_target, profile.board_family)
    ):
        reason = write_block or (
            f"first_install status={fi_status} is not a completed DCENT_OS "
            "install. Mining-proof is refused."
        )
        if write_block and "Mining-proof" not in reason:
            reason = (
                f"{write_block} Mining-proof cannot certify this SKU as "
                "DCENT_OS mining-proven."
            )
        return _blocked(
            reason,
            sku_class=sku,
            board_target=profile.board_target,
            ip=ip,
        )
    if (
        is_stock_first_install_block_sku(sku)
        and not looks_like_s19k(model, profile.board_target, profile.board_family)
    ):
        return _blocked(
            "first_install write-block: this SKU is not a completed DCENT_OS "
            "install. Mining-proof cannot certify this SKU as DCENT_OS "
            "mining-proven.",
            sku_class=sku,
            board_target=profile.board_target,
            ip=ip,
        )
    if looks_like_s19k(model, profile.board_target, profile.board_family):
        return VerifyAdmission(
            status=VERIFY_STATUS_ADMITTED,
            mining_proof_allowed=True,
            reason=(
                "S19k Pro identity is unique but no S19k yield floor is "
                "pinned. The S21 / Amlogic 80-chip floor is refused."
            ),
            next_action=f"dcent verify-mining {ip} --json",
            sku_class="s19k",
            board_target=profile.board_target,
            yield_floor=None,
            yield_floor_status="refused-s19k-s21-floor",
        )
    return VerifyAdmission(
        status=VERIFY_STATUS_ADMITTED,
        mining_proof_allowed=True,
        reason="Identity is unique and stock first-install is not blocking.",
        next_action=f"dcent verify-mining {ip} --json",
        sku_class=sku,
        board_target=profile.board_target,
        yield_floor_status="family-default",
    )
