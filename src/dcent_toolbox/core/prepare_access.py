# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Plan-only access-preparation stage for the North Star Prepare step.

Consumes the fail-closed capability profile. Never uploads a payload, never
opens SSH, never emits ``--yes``. Ambiguous control boards stay observe-only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from dcent_toolbox.core.device_capabilities import (
    DeviceCapabilityProfile,
    DeviceObservation,
    build_capability_profile,
    observations_from_mapping,
)


# Same cascade `dcent unlock --plan` would consider. Names only — no execution.
STOCK_ZYNQ_UNLOCK_METHODS: tuple[tuple[str, str], ...] = (
    ("pre-july", "CGI overwrite signature bypass"),
    ("july2019", "runme.sh patcher signature bypass"),
    ("config-restore", "Config restore injection"),
    ("ping", "Network diagnostics ping injection"),
    ("hostname", "Hostname command injection"),
)

PREPARE_STATE_DRY_RUN_READY = "dry_run_ready"
PREPARE_STATE_NOT_NEEDED = "not_needed"
PREPARE_STATE_OBSERVE = "observe"
PREPARE_STATE_BLOCKED = "blocked"


_METHOD_FROM_BYPASS = {
    "cgi_overwrite": "pre-july",
    "runme_patcher": "july2019",
    "cve_2018_11220_fileext": "hostname",
}

_FAMILY_TO_BOARD_CLASS = {
    "am1": "zynq",
    "am2": "zynq",
    "am3-bb": "beaglebone",
    "amlogic": "amlogic",
    "cv1835": "cvitek",
}


@dataclass(frozen=True)
class PrepareAccessPlan:
    """One plan-only Prepare/Unlock stage for a single miner."""

    state: str
    strategy: str
    command: str
    reason: str
    methods: tuple[dict[str, str], ...] = ()
    execution_allowed: bool = False
    destructive: bool = False
    capability: DeviceCapabilityProfile | None = None
    next_stage: str = "install --plan"
    recommended_method: str = ""
    install_rail: str = ""
    verdict: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "strategy": self.strategy,
            "command": self.command,
            "reason": self.reason,
            "methods": [dict(item) for item in self.methods],
            "execution_allowed": False,
            "destructive": False,
            "next_stage": self.next_stage,
            "recommended_method": self.recommended_method,
            "install_rail": self.install_rail,
            "verdict": self.verdict,
            "capability": self.capability.to_dict() if self.capability else None,
        }


def _board_class_for(profile: DeviceCapabilityProfile) -> str:
    family = (profile.board_family or "").strip().lower()
    return _FAMILY_TO_BOARD_CLASS.get(family, "")


def _classify_unlock_rail(obs: DeviceObservation | None, profile: DeviceCapabilityProfile):
    """Ask the shipped flashability table. Never contacts a miner."""

    from dcent_toolbox.preflight.sig_bypass import classify_sig_bypass

    board_class = _board_class_for(profile)
    if not board_class:
        target = (profile.board_target or "").lower()
        if target.startswith("am1") or target.startswith("am2"):
            board_class = "zynq"
        elif "amlogic" in target or target.startswith("am3-s"):
            board_class = "amlogic"
        elif "cv1835" in target:
            board_class = "cvitek"
        elif "am3-bb" in target:
            board_class = "beaglebone"
    model = profile.model or (obs.model if obs is not None else "")
    fw = profile.firmware_version or (obs.firmware_version if obs is not None else "")
    if not board_class:
        return None
    return classify_sig_bypass(board_class, model or None, fw_string=fw or None)


def _zynq_methods_for_rail(decision) -> tuple[tuple[dict[str, str], ...], str, str]:
    """Rank the five web methods from the flashability verdict."""

    recommended = ""
    next_stage = "install --plan"
    if decision is None:
        role = "candidate"
    else:
        verdict = getattr(decision.verdict, "value", decision.verdict)
        recommended = _METHOD_FROM_BYPASS.get(decision.bypass_method or "", "")
        if verdict == "RAIL_SHIFT" or decision.install_rail == "sd_card":
            role = "wrong-rail"
            recommended = "sd-card"
            next_stage = "sdcard write --dry-run"
        elif verdict == "RSA_WALL":
            role = "refused"
            recommended = ""
        elif verdict == "UNKNOWN_NEEDS_HARDWARE":
            role = "candidate"
            recommended = ""
        else:
            role = "fallback"
    methods: list[dict[str, str]] = []
    for mid, label in STOCK_ZYNQ_UNLOCK_METHODS:
        item_role = role
        if recommended and mid == recommended and role == "fallback":
            item_role = "recommended"
        methods.append({"id": mid, "display": label, "role": item_role})
    return tuple(methods), recommended, next_stage


def plan_access_preparation(
    obs: DeviceObservation | None = None,
    *,
    profile: DeviceCapabilityProfile | None = None,
) -> PrepareAccessPlan:
    """Build the Prepare/Unlock plan from observations or an existing profile."""

    if profile is None:
        if obs is None:
            raise ValueError("plan_access_preparation requires observations or a profile")
        profile = build_capability_profile(obs)
    ip = (obs.ip if obs is not None else "") or "<miner-ip>"
    access = profile.access_prep or {}
    strategy = str(access.get("strategy") or "unknown")
    command = str(access.get("command") or "")
    reason = str(access.get("reason") or "")
    needed = access.get("needed")

    if "--yes" in command:
        command = command.replace(" --yes", "").replace("--yes", "").strip()

    if profile.status in {"ambiguous", "incomplete"}:
        if profile.status == "ambiguous":
            observe_cmd = f"dcent fingerprint {ip}"
            reason = (
                "Control board is not unique. Do not run a generic unlock "
                "until the family is observed."
            )
        else:
            observe_cmd = command or f"dcent doctor {ip}"
        return PrepareAccessPlan(
            state=PREPARE_STATE_OBSERVE,
            strategy="observe",
            command=observe_cmd,
            reason=reason,
            methods=(),
            capability=profile,
            next_stage="identify",
        )

    if needed is False or strategy == "none":
        return PrepareAccessPlan(
            state=PREPARE_STATE_NOT_NEEDED,
            strategy="none",
            command="",
            reason=reason or "Access preparation is not required.",
            methods=(),
            capability=profile,
            next_stage="install --plan",
        )

    decision = _classify_unlock_rail(obs, profile)

    if strategy == "amlogic-usb-otg":
        return PrepareAccessPlan(
            state=PREPARE_STATE_DRY_RUN_READY,
            strategy=strategy,
            command=command,
            reason=reason,
            methods=(
                {
                    "id": "amlogic-usb-otg",
                    "display": "Amlogic USB-OTG downgrade-unlock (plan only)",
                    "role": "recommended",
                },
            ),
            capability=profile,
            next_stage="install --plan",
            recommended_method="amlogic-usb-otg",
            install_rail=(decision.install_rail if decision is not None else "usb_otg"),
            verdict=(
                getattr(decision.verdict, "value", decision.verdict)
                if decision is not None
                else ""
            ),
        )

    if strategy == "stock-ssh-enable":
        methods, recommended, next_stage = _zynq_methods_for_rail(decision)
        cmd = command or f"dcent unlock {ip} --plan"
        extra = reason
        if recommended == "sd-card":
            cmd = f"dcent sdcard write --dry-run"
            extra = (
                (reason + " ") if reason else ""
            ) + "Firmware date is past the web-signature window; SD is the rail, not unlock --yes."
        elif recommended:
            cmd = f"dcent unlock {ip} --plan --method {recommended}"
        if "--yes" in cmd:
            cmd = cmd.replace(" --yes", "").replace("--yes", "").strip()
        return PrepareAccessPlan(
            state=PREPARE_STATE_DRY_RUN_READY,
            strategy=strategy,
            command=cmd,
            reason=extra,
            methods=methods,
            capability=profile,
            next_stage=next_stage,
            recommended_method=recommended,
            install_rail=(decision.install_rail if decision is not None else "web_cgi"),
            verdict=(
                getattr(decision.verdict, "value", decision.verdict)
                if decision is not None
                else ""
            ),
        )

    if strategy == "bb-root-privesc":
        return PrepareAccessPlan(
            state=PREPARE_STATE_DRY_RUN_READY,
            strategy=strategy,
            command=command,
            reason=reason,
            methods=(
                {
                    "id": "bb-root-privesc",
                    "display": "BeagleBone root privilege escalation (plan only)",
                },
            ),
            capability=profile,
            next_stage="install --plan",
        )

    if strategy == "credential-walk":
        return PrepareAccessPlan(
            state=PREPARE_STATE_DRY_RUN_READY,
            strategy=strategy,
            command=command,
            reason=reason,
            methods=(
                {
                    "id": "credential-walk",
                    "display": "Try known firmware credentials (read-only probe)",
                },
            ),
            capability=profile,
            next_stage="install --plan",
        )

    if needed is None or strategy == "unknown":
        return PrepareAccessPlan(
            state=PREPARE_STATE_OBSERVE,
            strategy="unknown",
            command=command or f"dcent doctor {ip}",
            reason=reason or "SSH access has not been observed yet.",
            methods=(),
            capability=profile,
            next_stage="identify",
        )

    return PrepareAccessPlan(
        state=PREPARE_STATE_BLOCKED,
        strategy=strategy,
        command=command,
        reason=reason or "No safe access-preparation path for this identity.",
        methods=(),
        capability=profile,
        next_stage="doctor",
    )


def plan_access_preparation_from_mapping(raw: dict[str, Any]) -> PrepareAccessPlan:
    """Offline facts JSON → plan. No I/O besides the caller reading the file."""

    return plan_access_preparation(observations_from_mapping(raw))


