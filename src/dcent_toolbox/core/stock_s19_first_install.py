# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed stock Antminer S19 (base) first-install plan.

Plain S19 is not S19 Pro, not S19j Pro, not S19k Pro, not S21, and not T21.
A marketing "S19" name is not a control board (AM2 / BB / AML exist).
T21 is not S21. CVitek S21 and S21 Hydro are not the Amlogic S21 lane.
This planner never authorizes a write.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from dcent_toolbox.core.device_capabilities import (
    STATUS_AMBIGUOUS,
    STATUS_INCOMPLETE,
    DeviceCapabilityProfile,
    DeviceObservation,
    build_capability_profile,
    observations_from_mapping,
)


ROUTE_STOCK_AM2_S19 = "stock-am2-s19-evidence-gap"
ROUTE_STOCK_AM2_S19PRO = "stock-am2-s19pro-evidence-gap"
ROUTE_STOCK_AM2_S19JPRO = "stock-am2-s19jpro-zynq-evidence-gap"
WRITE_BLOCK_STATUSES = frozenset({"evidence-gap", "ambiguous", "incomplete"})

LANE_FIRST_INSTALL = "first-install"
LANE_UPGRADE = "upgrade"
LANE_OBSERVE = "observe"

SKU_BASE_S19 = "base-s19"
SKU_S19_PRO = "s19-pro"
SKU_S19J_PRO = "s19j-pro"
SKU_S19K = "s19k"
SKU_S19_XP = "s19-xp"
SKU_S21 = "s21"
SKU_T21 = "t21"
SKU_T19 = "t19"
SKU_AMBIGUOUS_S19 = "ambiguous-s19"

# Stock first-install SKUs that must not become plan-ready even when a
# filename exists. Unique S19j Pro Xilinx stays an upgrade lane.
# T21 / T19 are their own classes: not S21, not S19k, not a customer capsule.
_STOCK_FIRST_INSTALL_BLOCK_SKUS = frozenset(
    {
        SKU_S21,
        SKU_T21,
        SKU_T19,
        SKU_S19K,
        SKU_S19_XP,
        SKU_S19_PRO,
        SKU_BASE_S19,
    }
)

_STOCK_GAP_ROUTES = {
    "am2-s19": ROUTE_STOCK_AM2_S19,
    "am2-s19pro": ROUTE_STOCK_AM2_S19PRO,
    "am2-s19jpro-zynq": ROUTE_STOCK_AM2_S19JPRO,
    "am2-s19jpro": ROUTE_STOCK_AM2_S19JPRO,
}

_OBS_IDENTIFY = (
    "board_family / SoC / PCB / HWID (AM2, BB, Amlogic, CVitek, and BCB100 all exist)",
    "exact SKU token (S19 vs S19 Pro vs S19j Pro vs S19k vs S19 XP vs S21 vs T21 vs T19)",
)
_OBS_BASE_GAP = (
    "exact model, SoC, HWID, /proc/mtd from this unit — not from an S19 Pro or S19j Pro",
    "firmware_version / build date from this unit (do not use an S9 CGI rail)",
    "cold-boot / accepted-share / rollback evidence on a dedicated base-S19",
    "do not substitute an S19 Pro or S19j Pro signed package",
)
_OBS_PRO_GAP = (
    "stock S19 Pro is a named evidence-gap; it is not base S19 and not S19j Pro",
    "do not treat an S19j Pro XIL3 package as an S19 Pro first-install capsule",
)
_OBS_JPRO_GAP = (
    "stock S19j Pro first-install is a named evidence-gap even when a signed XIL3 name exists",
    "a filename match is not stock first-install authority and is not Ed25519",
)


def resolve_first_install_dict(
    first_install: dict[str, Any] | None,
    *,
    miner: Any = None,
    capability: dict[str, Any] | None = None,
    board_target: str = "",
) -> dict[str, Any]:
    """Return a first_install object, computing one from the miner if unstamped."""

    if isinstance(first_install, dict) and str(first_install.get("status") or ""):
        return first_install
    if miner is None:
        ident = (capability or {}).get("identity") or {}
        mapping = {
            "board_target": board_target or str(ident.get("board_target") or ""),
            "board_family": str(ident.get("board_family") or ""),
            "model": str(ident.get("model") or ""),
        }
        if not mapping["board_target"] and not mapping["model"]:
            return {}
        return plan_stock_s19_first_install_from_mapping(mapping).to_dict()
    from dcent_toolbox.core.device_capabilities import (
        build_capability_profile,
        observations_from_miner,
    )

    obs = observations_from_miner(miner)
    if board_target:
        from dataclasses import replace

        obs = replace(obs, board_target=board_target)
    if capability and capability.get("identity"):
        ident = capability.get("identity") or {}
        from dataclasses import replace

        obs = replace(
            obs,
            board_target=str(ident.get("board_target") or obs.board_target),
            board_family=str(ident.get("board_family") or obs.board_family),
            model=str(ident.get("model") or obs.model),
        )
    profile = build_capability_profile(obs)
    return plan_stock_s19_first_install(obs, profile=profile).to_dict()


def _stock_first_install_context(
    miner: Any,
    capability: dict[str, Any] | None,
    board_target: str = "",
) -> bool:
    """True when missing first_install must be resolved before a write.

    Covers the S19-class, S21-class, *and* T21-class stock first-install
    SKUs. S9 is not in this set (``classify_s19_sku`` returns empty).
    """

    parts = [board_target]
    if miner is not None:
        parts.append(getattr(miner, "model", "") or "")
        plat = getattr(miner, "platform", None)
        parts.append(getattr(plat, "board_target", "") or "")
    ident = (capability or {}).get("identity") or {}
    parts.append(str(ident.get("model") or ""))
    parts.append(str(ident.get("board_target") or ""))
    blob = " ".join(str(p) for p in parts)
    return bool(classify_s19_sku(model=blob, board_target=board_target))


def first_install_write_block(
    first_install: dict[str, Any] | None,
    *,
    capability: dict[str, Any] | None = None,
    miner: Any = None,
    board_target: str = "",
    guarded_amlogic_route: bool = False,
) -> str | None:
    """Return a --yes/write refusal, or None if this object does not block.

    ``unsupported`` / ``refused`` do not by themselves block a different
    board's legitimate route (S9, unique S19j Pro upgrade). A leftover
    S21 / T21 catalog alias with those statuses *is* a stock first-install
    refuse when ``sku_class`` is a blocked SKU.
    ``customer_writable=false`` on the capability profile does.
    Missing stamps are resolved from the miner when the context is an
    S19-class, S21-class, or T21-class stock first-install SKU.

    ``guarded_amlogic_route=True`` (set ONLY by ``execute_install`` for a
    plan that committed to the guarded Amlogic rootfs-window route with a
    restore-verified artifact of this exact unit) skips the *unstamped*
    context resolution: that route's own gates — identity-bound
    restore_verified artifact + root SSH + product-family + package-board
    match + payload window validation, all re-checked after this point —
    are a STRICTER identification than the S19-lane SKU heuristic, and the
    heuristic's ``_REFUSED_TARGETS`` (amlogic-s21, amlogic-s19k, ...) refuse
    because those targets are outside the *S19 first-install lane*, not
    because the unit is unidentified. An EXPLICITLY stamped blocking
    ``first_install`` dict and ``capability.customer_writable=false`` still
    refuse even on the guarded route (S19k Track2 stays blocked).
    """

    stamped = isinstance(first_install, dict) and str(first_install.get("status") or "")
    if stamped:
        fi = first_install
    elif guarded_amlogic_route:
        # Superseded by the route's own identity gates (see docstring):
        # evaluate only the explicit-stamp and customer_writable rules.
        fi = {}
    elif _stock_first_install_context(miner, capability, board_target):
        fi = resolve_first_install_dict(
            first_install,
            miner=miner,
            capability=capability,
            board_target=board_target,
        )
    else:
        return None
    status = str(fi.get("status") or "")
    sku = str(fi.get("sku_class") or "")
    packages = str(fi.get("signed_package_status") or "")
    if status in WRITE_BLOCK_STATUSES:
        reason = str(fi.get("reason") or "").strip()
        return (
            f"first_install status={status} refuses execution"
            + (f" ({reason})" if reason else "")
        )
    if sku in _STOCK_FIRST_INSTALL_BLOCK_SKUS and status in {
        "refused",
        "unsupported",
    }:
        return (
            f"first_install status={status} refuses stock first-install "
            f"(sku={sku or 'unknown'}, packages={packages or 'none'})"
        )
    if status == "refused" and packages in {"none", "", "not-applicable"}:
        return (
            f"first_install status=refused refuses stock first-install "
            f"(sku={sku or 'unknown'}, packages={packages or 'none'})"
        )
    cap = capability or {}
    if cap.get("customer_writable") is False:
        return "capability.customer_writable=false refuses execution"
    return None

def classify_s19_sku(*, model: str = "", board_target: str = "") -> str:
    """Fail-closed SKU class. Base S19 is not Pro / j / k / XP / S21 / T21.

    T21 is never classified as S21. S21 Hydro / CVitek S21 stay S21-class,
    which is still not S19.
    """

    text = f"{board_target} {model}".lower()
    tok = re.sub(r"[^a-z0-9]+", "", text)
    if not tok:
        return ""
    if "s19k" in tok:
        return SKU_S19K
    if "t21" in tok:
        return SKU_T21
    if "t19" in tok:
        return SKU_T19
    if re.search(r"s21(?!j)", tok) and "s19" not in tok:
        return SKU_S21
    if "s19xp" in tok:
        return SKU_S19_XP
    if "s19j" in tok:
        return SKU_S19J_PRO
    if "s19pro" in tok:
        return SKU_S19_PRO
    if "s19" in tok:
        return SKU_BASE_S19
    if re.search(r"s21(?!j)", tok):
        return SKU_S21
    return ""


def is_stock_first_install_block_sku(sku: str) -> bool:
    """True when this SKU cannot become a customer first-install write."""

    return sku in _STOCK_FIRST_INSTALL_BLOCK_SKUS


def _ambiguous_reason(sku: str) -> str:
    if sku == SKU_T21:
        return (
            "A marketing T21 name is not a control board "
            "(Amlogic / CVitek / Xilinx). Identify the board before any "
            "first-install plan."
        )
    if sku == SKU_T19:
        return (
            "A marketing T19 name is not a control board "
            "(AM2 / CVitek). Identify the board before any first-install plan."
        )
    if sku == SKU_S21:
        return (
            "A marketing S21 name is not a control board "
            "(Amlogic / CVitek / Xilinx). Identify the board before any "
            "first-install plan."
        )
    return (
        "A marketing S19 name is not a control board (AM2 / BB / AML). "
        "Identify the board before any first-install plan."
    )


def _signed_package_names(board_target: str) -> tuple[str, ...]:
    if not board_target:
        return ()
    from dcent_toolbox.core.artifact_locator import expected_filenames_for_board

    names = expected_filenames_for_board(board_target)
    if board_target == "am2-s19":
        return tuple(
            name
            for name in names
            if "s19pro" not in name.lower()
            and "s19j" not in name.lower()
            and "xil3" not in name.lower()
        )
    return names


_REFUSED_TARGETS = {
    "am2-s19pro": "S19 Pro is not the base S19 first-install path.",
    "am2-s19jpro-zynq": "S19j Pro is not the base S19 first-install path.",
    "am2-s19jpro": "S19j Pro is not the base S19 first-install path.",
    "am3-bb-s19jpro": "S19j Pro BB is not the base S19 first-install path.",
    "amlogic-s19j": "S19j Pro Amlogic is not the base S19 first-install path.",
    "amlogic-s19k": "S19k Pro is BM1366 NoPic, not base S19.",
    "am3-s19k": "S19k Pro is BM1366 NoPic, not base S19.",
    "amlogic-s21": "S21 is not S19.",
    "am3-s21": "S21 is not S19.",
    "amlogic-s21pro": "S21 Pro is not S19.",
    "am3-s21pro": "S21 Pro is not S19.",
    "amlogic-s21xp": "S21 XP is not S19.",
    "am3-s21xp": "S21 XP is not S19.",
    "am2-s19xp": "S19 XP is not the base S19 first-install path.",
    "amlogic-s19xp": "S19 XP is not the base S19 first-install path.",
    "amlogic-t21": "T21 is not S19.",
    "am3-t21": "T21 is not S19.",
    "cv1835-t21": "T21 CVitek is not S19.",
    "t21-xil": "T21 Xilinx is not S19.",
    "am2-xil-t21": "T21 Xilinx is not S19.",
    "cv1835-s21": "S21 CVitek is not S19.",
    "s21-hydro-xil": "S21 Hydro is not S19.",
    "am2-xil-s21-hydro": "S21 Hydro is not S19.",
    "am2-xil-t19": "T19 is not S19.",
    "cv1835-t19": "T19 CVitek is not S19.",
}


@dataclass(frozen=True)
class StockS19FirstInstallPlan:
    status: str
    board_target: str
    route_id: str
    reason: str
    next_action: str
    customer_writable: bool = False
    execution_allowed: bool = False
    destructive: bool = False
    inherits_s19pro: bool = False
    inherits_s19jpro: bool = False
    sku_class: str = ""
    stock_route_id: str = ""
    signed_package_names: tuple[str, ...] = ()
    signed_package_status: str = "none"
    required_next_observations: tuple[str, ...] = ()
    candidate_board_families: tuple[str, ...] = ()
    no_customer_stock_capsule: bool = True
    lane: str = LANE_FIRST_INSTALL

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "board_target": self.board_target,
            "route_id": self.route_id,
            "reason": self.reason,
            "next_action": self.next_action,
            "customer_writable": False,
            "execution_allowed": False,
            "destructive": False,
            "inherits_s19pro": False,
            "inherits_s19jpro": False,
            "sku_class": self.sku_class,
            "stock_route_id": self.stock_route_id,
            "signed_package_names": list(self.signed_package_names),
            "signed_package_status": self.signed_package_status,
            "required_next_observations": list(self.required_next_observations),
            "candidate_board_families": list(self.candidate_board_families),
            "no_customer_stock_capsule": True,
            "lane": self.lane,
        }


def _package_status(names: tuple[str, ...], *, stock_lane: bool) -> str:
    if not names:
        return "none"
    if stock_lane:
        return "named-not-stock-first-install"
    return "not-applicable"


def plan_stock_s19_first_install(
    obs: DeviceObservation | None = None,
    *,
    profile: DeviceCapabilityProfile | None = None,
) -> StockS19FirstInstallPlan:
    """Plan stock S19-class first-install. Never writes. Never inherits Pro/k/S21/T21."""

    if profile is None:
        if obs is None:
            raise ValueError("plan_stock_s19_first_install requires observations or a profile")
        profile = build_capability_profile(obs)
    ip = (obs.ip if obs is not None else "") or "<miner-ip>"
    target = profile.board_target or ""
    model = profile.model or (obs.model if obs is not None else "") or ""
    sku = classify_s19_sku(model=model, board_target=target)
    families = tuple(profile.candidate_board_families or ())
    packages = _signed_package_names(target)
    stock_route = _STOCK_GAP_ROUTES.get(target, "")

    if target in _REFUSED_TARGETS:
        reason = _REFUSED_TARGETS[target]
        if sku == SKU_S19_PRO:
            obs_next = _OBS_PRO_GAP
        elif sku == SKU_S19J_PRO:
            obs_next = _OBS_JPRO_GAP
        else:
            obs_next = _OBS_IDENTIFY
        upgrade = (
            sku == SKU_S19J_PRO
            and _package_status(packages, stock_lane=bool(stock_route))
            == "named-not-stock-first-install"
        )
        return StockS19FirstInstallPlan(
            status="refused",
            board_target=target,
            route_id="",
            reason=reason,
            next_action=(
                f"dcent install {ip} --plan"
                if upgrade
                else f"dcent fingerprint {ip}"
            ),
            sku_class=sku,
            stock_route_id=stock_route,
            signed_package_names=packages,
            signed_package_status=_package_status(packages, stock_lane=bool(stock_route)),
            required_next_observations=obs_next,
            candidate_board_families=families,
            lane=LANE_UPGRADE if upgrade else LANE_FIRST_INSTALL,
        )

    if target == "am2-s19" and sku not in {SKU_BASE_S19, ""}:
        return StockS19FirstInstallPlan(
            status="refused",
            board_target=target,
            route_id="",
            reason="Model token is not base S19.",
            next_action=f"dcent fingerprint {ip}",
            sku_class=sku,
            signed_package_status="none",
            required_next_observations=_OBS_IDENTIFY,
            candidate_board_families=families,
        )

    if profile.status in {STATUS_AMBIGUOUS, STATUS_INCOMPLETE} or not target:
        return StockS19FirstInstallPlan(
            status="ambiguous" if profile.status == STATUS_AMBIGUOUS else "incomplete",
            board_target="",
            route_id="",
            reason=_ambiguous_reason(sku),
            next_action=f"dcent fingerprint {ip}",
            sku_class=sku or SKU_AMBIGUOUS_S19,
            signed_package_names=(),
            signed_package_status="none",
            required_next_observations=_OBS_IDENTIFY,
            candidate_board_families=families,
            lane=LANE_OBSERVE,
        )

    if target != "am2-s19":
        return StockS19FirstInstallPlan(
            status="unsupported",
            board_target=target,
            route_id="",
            reason=(
                f"{target} is not the stock base-S19 (am2-s19) first-install lane."
            ),
            next_action=f"dcent install {ip} --plan",
            sku_class=sku,
            stock_route_id=stock_route,
            signed_package_names=packages,
            signed_package_status=_package_status(packages, stock_lane=False),
            required_next_observations=_OBS_IDENTIFY if sku else (),
            candidate_board_families=families,
        )

    if sku not in {SKU_BASE_S19, ""} or "s19k" in model.lower():
        return StockS19FirstInstallPlan(
            status="refused",
            board_target=target,
            route_id="",
            reason="Model token is not base S19.",
            next_action=f"dcent fingerprint {ip}",
            sku_class=sku or SKU_BASE_S19,
            signed_package_status="none",
            required_next_observations=_OBS_IDENTIFY,
            candidate_board_families=families,
        )

    return StockS19FirstInstallPlan(
        status="evidence-gap",
        board_target="am2-s19",
        route_id=ROUTE_STOCK_AM2_S19,
        reason=(
            "Stock base S19 (am2) is a named evidence-gap. It must not inherit "
            "S19 Pro or S19j Pro. No customer first-install capsule; nothing is written."
        ),
        next_action=f"dcent fingerprint {ip}",
        sku_class=SKU_BASE_S19,
        stock_route_id=ROUTE_STOCK_AM2_S19,
        signed_package_names=packages,
        signed_package_status="none",
        required_next_observations=_OBS_BASE_GAP,
        candidate_board_families=families,
        lane=LANE_FIRST_INSTALL,
    )


def plan_stock_s19_first_install_from_mapping(raw: dict[str, Any]) -> StockS19FirstInstallPlan:
    return plan_stock_s19_first_install(observations_from_mapping(raw))
