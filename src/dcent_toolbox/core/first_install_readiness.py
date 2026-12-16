# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed first-install readiness for the North Star install step.

Composes the shipped identity, prepare, artifact, first-install, and
verify planners. Never invents a download URL. Never authorizes a write.
Filename / pin-hash match is not Ed25519.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from dcent_toolbox.core.artifact_fetch import (
    ArtifactStage,
    build_artifact_stage,
)
from dcent_toolbox.core.device_capabilities import (
    STATUS_AMBIGUOUS,
    STATUS_INCOMPLETE,
    DeviceCapabilityProfile,
    DeviceObservation,
    build_capability_profile,
    observations_from_mapping,
)
from dcent_toolbox.core.prepare_access import (
    PREPARE_STATE_BLOCKED,
    PREPARE_STATE_OBSERVE,
    PrepareAccessPlan,
    plan_access_preparation,
)
from dcent_toolbox.core.stock_s19_first_install import (
    StockS19FirstInstallPlan,
    first_install_write_block,
    plan_stock_s19_first_install,
)
from dcent_toolbox.core.verify_admission import (
    VerifyAdmission,
    looks_like_s19k,
    looks_like_s21,
    plan_verify_admission,
)


READINESS_OBSERVE = "observe"
READINESS_BLOCKED = "blocked"
READINESS_PLAN_READY = "plan-ready"

GATE_PASS = "pass"
GATE_FAIL = "fail"
GATE_SKIP = "skip"


@dataclass(frozen=True)
class FirstInstallReadiness:
    status: str
    ready_for_plan: bool
    write_allowed: bool
    reason: str
    next_action: str
    board_target: str = ""
    blockers: tuple[str, ...] = ()
    gates: dict[str, str] | None = None
    signature_proof: str = ""
    ed25519_verified: bool = False
    execution_allowed: bool = False
    destructive: bool = False
    fetch: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "ready_for_plan": bool(self.ready_for_plan) and self.status == READINESS_PLAN_READY,
            "write_allowed": False,
            "reason": self.reason,
            "next_action": self.next_action,
            "board_target": self.board_target,
            "blockers": list(self.blockers),
            "gates": dict(self.gates or {}),
            "signature_proof": self.signature_proof,
            "ed25519_verified": bool(self.ed25519_verified)
            and self.signature_proof == "signed",
            "execution_allowed": False,
            "destructive": False,
            "fetch": False,
        }


def _strip_yes(command: str) -> str:
    text = command or ""
    if "--yes" not in text:
        return text
    return text.replace(" --yes", "").replace("--yes", "").strip()


def _s19k_s21_collision(*, identity_parts: tuple[str, ...], package_parts: tuple[str, ...]) -> bool:
    """True when identity is S19k and the named package looks like S21.

    Identity and package strings are scored separately. Joining them first
    makes ``looks_like_s21`` return false (it treats any ``s19k`` blob as
    not-S21), which would hide an S21 filename on an S19k board.
    """

    return looks_like_s19k(*identity_parts) and looks_like_s21(*package_parts)


def _s21_s19k_collision(*, identity_parts: tuple[str, ...], package_parts: tuple[str, ...]) -> bool:
    """True when identity is S21 and the named package looks like S19k.

    Lane C1 (2026-10-11): the symmetric half of ``_s19k_s21_collision``.
    Without it an S19k-named package on an S21 board only failed later (the
    board-keyed expected-filename miss), with no typed collision blocker —
    the exact ambiguity the original gate was built to remove. S21 (BM1368)
    and S19k Pro (BM1366 NoPic) share the Amlogic control board but are
    distinct SKUs; neither direction may silently borrow the other's image.
    """

    return looks_like_s21(*identity_parts) and looks_like_s19k(*package_parts)


def plan_first_install_readiness(
    obs: DeviceObservation | None = None,
    *,
    profile: DeviceCapabilityProfile | None = None,
    prepare: PrepareAccessPlan | None = None,
    artifact: ArtifactStage | None = None,
    first_install: StockS19FirstInstallPlan | None = None,
    verify: VerifyAdmission | None = None,
    search_roots=None,
    url: str | None = None,
) -> FirstInstallReadiness:
    """Compose one fail-closed readiness verdict. No I/O beyond artifact locate."""

    if profile is None:
        if obs is None:
            raise ValueError("plan_first_install_readiness requires observations or a profile")
        profile = build_capability_profile(obs)
    if prepare is None:
        prepare = plan_access_preparation(obs, profile=profile)
    if artifact is None:
        artifact = build_artifact_stage(
            obs, profile=profile, search_roots=search_roots, url=url
        )
    if first_install is None:
        first_install = plan_stock_s19_first_install(obs, profile=profile)
    if verify is None:
        verify = plan_verify_admission(
            obs, profile=profile, first_install=first_install.to_dict()
        )

    ip = (obs.ip if obs is not None else "") or "<miner-ip>"
    target = profile.board_target or ""
    gates = {
        "identity": GATE_FAIL,
        "prepare": GATE_FAIL,
        "artifact": GATE_FAIL,
        "first_install": GATE_FAIL,
        "verify": GATE_SKIP,
    }
    blockers: list[str] = []

    if profile.status in {STATUS_AMBIGUOUS, STATUS_INCOMPLETE} or not target:
        blockers.append("identity")
        next_cmd = _strip_yes(
            (profile.next_action or {}).get("command") or f"dcent fingerprint {ip}"
        )
        return FirstInstallReadiness(
            status=READINESS_OBSERVE,
            ready_for_plan=False,
            write_allowed=False,
            reason=(
                "Control board is not unique. First-install is observe-only."
            ),
            next_action=next_cmd,
            board_target="",
            blockers=tuple(blockers),
            gates=gates,
        )
    gates["identity"] = GATE_PASS

    names = tuple(artifact.locate.expected_filenames)
    inspect_name = artifact.inspect.path or ""
    if _s19k_s21_collision(
        identity_parts=(target, profile.model),
        package_parts=names + (inspect_name,),
    ):
        blockers.append("s19k-is-not-s21")
        gates["artifact"] = GATE_FAIL
        return FirstInstallReadiness(
            status=READINESS_BLOCKED,
            ready_for_plan=False,
            write_allowed=False,
            reason="S19k Pro is BM1366 NoPic and is not S21. Refusing this package.",
            next_action=f"dcent artifact --board {target}",
            board_target=target,
            blockers=tuple(blockers),
            gates=gates,
        )
    if _s21_s19k_collision(
        identity_parts=(target, profile.model),
        package_parts=names + (inspect_name,),
    ):
        blockers.append("s21-is-not-s19k")
        gates["artifact"] = GATE_FAIL
        return FirstInstallReadiness(
            status=READINESS_BLOCKED,
            ready_for_plan=False,
            write_allowed=False,
            reason=(
                "This S21-class board is BM1368 and is not S19k Pro "
                "(BM1366 NoPic). Refusing the S19k-named package."
            ),
            next_action=f"dcent artifact --board {target}",
            board_target=target,
            blockers=tuple(blockers),
            gates=gates,
        )

    write_block = first_install_write_block(
        first_install.to_dict(),
        capability=profile.to_dict(),
        board_target=target,
    )
    if write_block:
        blockers.append("first_install")
        gates["first_install"] = GATE_FAIL
        return FirstInstallReadiness(
            status=READINESS_BLOCKED,
            ready_for_plan=False,
            write_allowed=False,
            reason=write_block,
            next_action=_strip_yes(first_install.next_action or f"dcent fingerprint {ip}"),
            board_target=target,
            blockers=tuple(blockers),
            gates=gates,
        )
    gates["first_install"] = GATE_PASS

    if prepare.state in {PREPARE_STATE_OBSERVE, PREPARE_STATE_BLOCKED}:
        blockers.append("prepare")
        return FirstInstallReadiness(
            status=READINESS_OBSERVE if prepare.state == PREPARE_STATE_OBSERVE else READINESS_BLOCKED,
            ready_for_plan=False,
            write_allowed=False,
            reason=prepare.reason or "Access preparation is not ready.",
            next_action=_strip_yes(prepare.command or f"dcent prepare --board {target}"),
            board_target=target,
            blockers=tuple(blockers),
            gates=gates,
        )
    gates["prepare"] = GATE_PASS

    inspect = artifact.inspect
    fetch = artifact.fetch
    offered = (url or "").strip()
    url_refused = fetch.url_status in {
        "operator_url_refused",
        "operator_url_not_in_catalog",
    }
    # Fetch planner nulls url= on refuse. A local filename match also skips
    # the offered URL. Treat any non-catalog operator URL as refused here.
    if url_refused or (offered and fetch.url_status != "catalog"):
        blockers.append("artifact_url")
        gates["artifact"] = GATE_FAIL
        return FirstInstallReadiness(
            status=READINESS_BLOCKED,
            ready_for_plan=False,
            write_allowed=False,
            reason="Refusing an unpublished or operator-invented package URL.",
            next_action=_strip_yes(fetch.next_action or f"dcent artifact --board {target}"),
            board_target=target,
            blockers=tuple(blockers),
            gates=gates,
        )
    if not inspect.inspect_ok:
        blockers.append("artifact")
        detail = inspect.reason or fetch.reason or "Named signed package is not present and inspected."
        return FirstInstallReadiness(
            status=READINESS_BLOCKED,
            ready_for_plan=False,
            write_allowed=False,
            reason=detail,
            next_action=_strip_yes(
                artifact.locate.next_action or f"dcent artifact --board {target}"
            ),
            board_target=target,
            blockers=tuple(blockers),
            gates=gates,
            signature_proof=inspect.signature_status or "",
        )
    gates["artifact"] = GATE_PASS
    if verify.status:
        gates["verify"] = GATE_PASS if verify.mining_proof_allowed else GATE_SKIP

    sig = inspect.signature_status or ""
    next_cmd = _strip_yes(
        (profile.next_action or {}).get("command") or f"dcent install {ip} --plan"
    )
    return FirstInstallReadiness(
        status=READINESS_PLAN_READY,
        ready_for_plan=True,
        write_allowed=False,
        reason=(
            "Identity, prepare, and a pin-inspected local package are present. "
            "This is not Ed25519 write authority. Next is install --plan."
        ),
        next_action=next_cmd,
        board_target=target,
        blockers=(),
        gates=gates,
        signature_proof=sig,
        ed25519_verified=sig == "signed",
    )


def plan_first_install_readiness_from_mapping(
    raw: dict[str, Any],
    *,
    search_roots=None,
    url: str | None = None,
) -> FirstInstallReadiness:
    return plan_first_install_readiness(
        observations_from_mapping(raw),
        search_roots=search_roots,
        url=url,
    )
