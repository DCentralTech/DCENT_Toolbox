# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Safe unlock rehearsal: build the real payload, never upload it.

North Star Prepare. Consumes the G19 prepare plan, runs the shipped
payload builders, and reports sha256/size. No miner contact. No ``--yes``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Callable

from dcent_toolbox.core.device_capabilities import (
    DeviceCapabilityProfile,
    DeviceObservation,
    build_capability_profile,
    observations_from_mapping,
)
from dcent_toolbox.core.prepare_access import (
    PREPARE_STATE_OBSERVE,
    PREPARE_STATE_BLOCKED,
    PrepareAccessPlan,
    plan_access_preparation,
)
from dcent_toolbox.exploits.signature_bypass import (
    build_july2019_bypass,
    build_signature_bypass,
)


REHEARSAL_BUILT = "built"
REHEARSAL_NO_ARCHIVE = "no-archive"
REHEARSAL_SKIPPED = "skipped"
REHEARSAL_REFUSED = "refused"

_BUILDERS: dict[str, tuple[str, Callable[[], bytes]]] = {
    "pre-july": ("signature.tar.gz", build_signature_bypass),
    "july2019": ("dcent-sig-patcher.tar.gz", build_july2019_bypass),
}


@dataclass(frozen=True)
class UnlockRehearsal:
    status: str
    method: str
    filename: str
    sha256: str
    bytes: int
    reason: str
    next_action: str
    uploaded: bool = False
    network: bool = False
    execution_allowed: bool = False
    destructive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "method": self.method,
            "filename": self.filename,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "reason": self.reason,
            "next_action": self.next_action,
            "uploaded": False,
            "network": False,
            "execution_allowed": False,
            "destructive": False,
        }


def _strip_yes(command: str) -> str:
    text = command or ""
    if "--yes" not in text:
        return text
    return text.replace(" --yes", "").replace("--yes", "").strip()


def plan_unlock_rehearsal(
    obs: DeviceObservation | None = None,
    *,
    profile: DeviceCapabilityProfile | None = None,
    prepare: PrepareAccessPlan | None = None,
) -> UnlockRehearsal:
    """Build the recommended unlock archive in-process. Never uploads."""

    if prepare is None:
        if profile is None and obs is None:
            raise ValueError("plan_unlock_rehearsal requires observations, a profile, or a prepare plan")
        prepare = plan_access_preparation(obs, profile=profile)
        if profile is None and obs is not None:
            profile = build_capability_profile(obs)

    next_cmd = _strip_yes(prepare.command or "")
    method = (prepare.recommended_method or "").strip()

    if prepare.state in {PREPARE_STATE_OBSERVE, PREPARE_STATE_BLOCKED}:
        return UnlockRehearsal(
            status=REHEARSAL_SKIPPED,
            method="",
            filename="",
            sha256="",
            bytes=0,
            reason=prepare.reason or "Unlock rehearsal skipped until the board is unique.",
            next_action=next_cmd or "dcent fingerprint <miner-ip>",
        )

    if prepare.strategy == "amlogic-usb-otg" or method == "amlogic-usb-otg":
        return UnlockRehearsal(
            status=REHEARSAL_NO_ARCHIVE,
            method="amlogic-usb-otg",
            filename="",
            sha256="",
            bytes=0,
            reason=(
                "Amlogic USB-OTG is not a Zynq web-signature archive. "
                "Nothing was built or uploaded."
            ),
            next_action=next_cmd,
        )

    if method == "sd-card" or prepare.verdict == "RAIL_SHIFT":
        return UnlockRehearsal(
            status=REHEARSAL_NO_ARCHIVE,
            method="sd-card",
            filename="",
            sha256="",
            bytes=0,
            reason=(
                "Firmware date is past the web-signature window. "
                "No Zynq unlock archive is built."
            ),
            next_action=next_cmd or "dcent sdcard write --dry-run",
        )

    if prepare.verdict == "RSA_WALL":
        return UnlockRehearsal(
            status=REHEARSAL_REFUSED,
            method=method,
            filename="",
            sha256="",
            bytes=0,
            reason="RSA wall: no web-signature archive is built or uploaded.",
            next_action=next_cmd,
        )

    if method in {"hostname", "ping", "config-restore"}:
        return UnlockRehearsal(
            status=REHEARSAL_NO_ARCHIVE,
            method=method,
            filename="",
            sha256="",
            bytes=0,
            reason=(
                f"{method} is an HTTP injection, not a staged tar. "
                "Nothing was uploaded."
            ),
            next_action=next_cmd,
        )

    builder = _BUILDERS.get(method)
    if builder is None:
        return UnlockRehearsal(
            status=REHEARSAL_SKIPPED,
            method=method,
            filename="",
            sha256="",
            bytes=0,
            reason=(
                "No unique unlock archive to build yet. "
                "Supply firmware_version so the rail can be selected."
            ),
            next_action=next_cmd or "dcent prepare --from-facts <file.json>",
        )

    filename, build = builder
    payload = build()
    digest = hashlib.sha256(payload).hexdigest()
    return UnlockRehearsal(
        status=REHEARSAL_BUILT,
        method=method,
        filename=filename,
        sha256=digest,
        bytes=len(payload),
        reason=(
            f"Built {filename} ({len(payload)} bytes) for {method}. "
            "Pin-hash of the payload is not a live unlock. Nothing was uploaded."
        ),
        next_action=next_cmd,
    )


def plan_unlock_rehearsal_from_mapping(raw: dict[str, Any]) -> UnlockRehearsal:
    return plan_unlock_rehearsal(observations_from_mapping(raw))
