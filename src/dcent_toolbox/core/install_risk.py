# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Warn-and-acknowledge model for maturity-tier install policy.

Operator policy (2026-10-06): people are never *prevented* from installing
DCENT_OS on hardware they own because of a maturity label. When the generated
hardware-enablement matrix says a board is not yet a public-beta target, the
Toolbox shows a specific risk warning and requires one explicit
acknowledgement before it continues:

* interactively, by typing ``yes`` at the prompt when a TTY is attached, or
* non-interactively, with the single consistent flag :data:`ACCEPT_RISK_FLAG`.

Without acknowledgement the command stops with a message that says exactly
how to proceed. That stop is the acknowledgement step, not a refusal.

What this module does NOT cover (those keep their own refuse-unless-override
or hard-refusal semantics): artifact signature/integrity verification,
wrong-target identity checks, physical-damage guards (dsPIC fw=0x86, hashboard
EEPROM header, retired-unit registry, evidence-gap brick-guard IPs, EEPROM
write-protect), and lanes where no writer/artifact exists at all (an
acknowledgement cannot create an install method that is not implemented).

The matrix values stay truthful (``denied`` / ``lab_only`` / ``public_beta``
/ ``production``); they now select the tier label and warning text.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field, replace
from typing import Any, Callable

#: The single generic acknowledgement flag for maturity-tier warnings.
ACCEPT_RISK_FLAG = "--accept-risk"

#: Distinct named severe-condition override flags (NEVER implied by --accept-risk or --yes).
HISTORICAL_RECOVERY_FLAG = "--historical-recovery"
ACCEPT_LINEAGE_MISMATCH_FLAG = "--accept-lineage-mismatch"
SKIP_BACKUP_FLAG = "--skip-backup"

#: Raw ``install_authorization`` values that need no extra acknowledgement.
ADMITTED_TIERS = frozenset({"public_beta", "production"})

#: User-facing tier names for raw matrix ``*_authorization`` values.
TIER_LABELS: dict[str, str] = {
    "production": "Production",
    "public_beta": "Public beta",
    "lab_only": "Lab preview",
    "denied": "Developer preview (not yet validated on hardware)",
}

#: Prefix of the planner blocker that marks a pending acknowledgement. The CLI
#: recognises it so it can prompt (TTY) or print the exact flag to pass.
RISK_ACK_BLOCKER_PREFIX = "Risk acknowledgement required"

ACK_METHOD_FLAG = "flag"
ACK_METHOD_PROMPT = "prompt"


INSTALL_ISSUE_URL = "https://github.com/DCentralTech/DCENT_OS/issues"
INSTALL_SUPPORT_COMMAND = "dcent support bundle --evidence <install-report.json>"


def tier_label(authorization: str) -> str:
    """Return the user-facing tier name for a raw matrix authorization value."""

    return TIER_LABELS.get((authorization or "").strip(), "Unclassified")


def requires_acknowledgement(authorization: str) -> bool:
    """True when the tier needs an explicit acknowledgement before acting."""

    return (authorization or "").strip() not in ADMITTED_TIERS


_UPDATE_MATURITY_TEXT = {
    "not_implemented": "the persistent update mechanism for this board is not validated",
    "experimental": "the persistent update path is experimental (not yet live-validated)",
}
_RECOVERY_MATURITY_TEXT = {
    "not_implemented": "no DCENT_OS recovery path has been validated on this board",
    "evidence_only": "recovery is documented from evidence only and has not been exercised on hardware",
}
_EXTERNAL_MEDIA_MATURITY_TEXT = {
    "artifact_generated": "the boot media has been generated but never written and booted on this board",
    "media_written": "the boot media has been written but a cold boot has not been witnessed",
}


def _unproven_facets(row: Any, surface: str) -> tuple[str, ...]:
    items: list[str] = []
    if surface == "external_media":
        text = _EXTERNAL_MEDIA_MATURITY_TEXT.get(getattr(row, "external_media_maturity", ""))
        if text:
            items.append(text)
    else:
        text = _UPDATE_MATURITY_TEXT.get(getattr(row, "update_maturity", ""))
        if text:
            items.append(text)
        if getattr(row, "artifact_maturity", "") == "experimental":
            items.append("the DCENT_OS image for this board is experimental")
        if getattr(row, "storage_topology", "") == "unknown":
            items.append("the on-board storage layout has not been confirmed for DCENT_OS")
        if not getattr(row, "public_beta_install", False):
            items.append("first install on this board has not been validated in the public beta")
    text = _RECOVERY_MATURITY_TEXT.get(getattr(row, "recovery_maturity", ""))
    if text:
        items.append(text)
    return tuple(items)


_GENERIC_RISKS = (
    "the miner may fail to boot, stop hashing, or behave differently than on a public-beta board",
    "you may need physical recovery (SD card, serial console, or a NAND/eMMC reflash)",
)
_GENERIC_RECOVERY = (
    "keep the stock/firmware backup the install flow captures (--artifact-dir) somewhere safe",
    "revert with `dcent install <ip> --revert-to-stock` where a revert route exists, "
    "or boot recovery media (`dcent sdcard guide`)",
    "hardware-safety guards (dsPIC/EEPROM/retired-unit/brick-guard) still apply and are not "
    "waived by this acknowledgement",
)


@dataclass(frozen=True)
class RiskWarning:
    """A specific maturity-tier warning plus its acknowledgement state."""

    board_target: str
    tier: str
    surface: str = "install"
    route_id: str = ""
    unproven: tuple[str, ...] = ()
    risks: tuple[str, ...] = _GENERIC_RISKS
    recovery: tuple[str, ...] = _GENERIC_RECOVERY
    acknowledgement_required: bool = True
    acknowledged: bool = False
    acknowledgement_method: str = ""
    extra: tuple[str, ...] = field(default_factory=tuple)

    @property
    def tier_label(self) -> str:
        return tier_label(self.tier)

    @property
    def pending(self) -> bool:
        return self.acknowledgement_required and not self.acknowledged

    @property
    def summary(self) -> str:
        what = {
            "install": "DCENT_OS install",
            "external_media": "SD/removable boot media",
            "self_update": "DCENT_OS self-update",
        }.get(self.surface, "this action")
        subject = self.board_target or "this board"
        return (
            f"{subject} is a {self.tier_label} target for {what}: it works in development "
            "but is not yet a validated public-beta target."
        )

    def acknowledge(self, method: str) -> "RiskWarning":
        return replace(self, acknowledged=True, acknowledgement_method=method)

    def how_to_proceed(self) -> str:
        return (
            f"Review the warning above, then re-run with {ACCEPT_RISK_FLAG} "
            "(or answer 'yes' at the prompt in an interactive terminal) to proceed."
        )

    def blocker_text(self) -> str:
        return (
            f"{RISK_ACK_BLOCKER_PREFIX}: {self.summary} {self.how_to_proceed()}"
        )

    def render_lines(self) -> list[str]:
        lines = [
            f"WARNING - {self.tier_label} tier ({self.board_target or 'unknown target'})",
            f"  {self.summary}",
        ]
        if self.route_id:
            lines.append(f"  Route: {self.route_id}")
        if self.unproven:
            lines.append("  Not yet proven:")
            lines += [f"    - {item}" for item in self.unproven]
        lines.append("  What could go wrong:")
        lines += [f"    - {item}" for item in self.risks]
        lines.append("  How to recover:")
        lines += [f"    - {item}" for item in self.recovery]
        lines += [f"  {item}" for item in self.extra]
        if self.acknowledged:
            lines.append(f"  Acknowledged ({self.acknowledgement_method}).")
            if self.board_target == "avalon-nano3s":
                try:
                    from .nano3s_install_warning import ISSUE_URL, SUPPORT_PLAN
                except ImportError:
                    ISSUE_URL = INSTALL_ISSUE_URL
                    SUPPORT_PLAN = "dcent support bundle --dry-run DEVICE"
                lines.extend([
                    f"  Report an issue at {ISSUE_URL}",
                    f"  Preview a redacted local archive with {SUPPORT_PLAN}",
                ])
            else:
                lines.append(f"  Report an issue at {INSTALL_ISSUE_URL}. Attach evidence with {INSTALL_SUPPORT_COMMAND}.")
        elif self.acknowledgement_required:
            lines.append(f"  {self.how_to_proceed()}")
        return lines

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "board_target": self.board_target,
            "tier": self.tier,
            "tier_label": self.tier_label,
            "surface": self.surface,
            "route_id": self.route_id,
            "summary": self.summary,
            "unproven": list(self.unproven),
            "risks": list(self.risks),
            "recovery": list(self.recovery),
            "acknowledgement_required": self.acknowledgement_required,
            "acknowledged": self.acknowledged,
            "acknowledgement_method": self.acknowledgement_method,
            "acknowledge_flag": ACCEPT_RISK_FLAG,
            "issue_url": INSTALL_ISSUE_URL,
            "support_command": INSTALL_SUPPORT_COMMAND,
        }
        if self.acknowledged and self.board_target == "avalon-nano3s":
            try:
                from .nano3s_install_warning import ISSUE_URL, SUPPORT_PLAN
            except ImportError:
                ISSUE_URL = INSTALL_ISSUE_URL
                SUPPORT_PLAN = "dcent support bundle --dry-run DEVICE"
            result["owner_support"] = {"issue_url": ISSUE_URL, "redacted_bundle_plan": SUPPORT_PLAN}
        return result


def risk_review_subject(row: dict) -> dict:
    """Identify the device, artifact, route and warning reviewed in a plan."""
    warning = row.get("risk_warning") or {}
    return {
        "ip": row.get("ip"),
        "identity": row.get("identity"),
        "artifact_state": row.get("artifact_state"),
        "origin": row.get("origin_observations"),
        "assumed_origin": row.get("assumed_origin"),
        "method": row.get("method"),
        "package": row.get("package"),
        "board_target": row.get("board_target"),
        "route_id": (row.get("planner") or {}).get("route_id"),
        "warning": {k: v for k, v in warning.items() if k not in ("acknowledged", "acknowledgement_method")},
    }


def warning_for_row(
    row: Any,
    *,
    surface: str = "install",
    route_id: str = "",
    tier: str | None = None,
) -> RiskWarning:
    """Build the specific warning for one enablement-matrix row."""

    raw_tier = tier
    if raw_tier is None:
        raw_tier = (
            getattr(row, "external_media_authorization", "")
            if surface == "external_media"
            else getattr(row, "install_authorization", "")
        )
    return RiskWarning(
        board_target=getattr(row, "board_target", "") or "",
        tier=raw_tier or "",
        surface=surface,
        route_id=route_id,
        unproven=_unproven_facets(row, surface),
        acknowledgement_required=requires_acknowledgement(raw_tier or ""),
    )


def stdin_is_interactive() -> bool:
    try:
        return bool(sys.stdin and sys.stdin.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def resolve_acknowledgement(
    warning: RiskWarning,
    *,
    accept_risk: bool,
    interactive: bool | None = None,
    prompt: Callable[[str], str] | None = None,
    emit: Callable[[str], None] | None = None,
) -> RiskWarning:
    """Return ``warning`` acknowledged by flag or prompt, else unchanged.

    ``interactive`` defaults to "stdin is a TTY". A non-interactive caller
    without ``accept_risk`` gets the unacknowledged warning back and must stop
    with :meth:`RiskWarning.how_to_proceed`.
    """

    if not warning.acknowledgement_required or warning.acknowledged:
        return warning
    if accept_risk:
        return warning.acknowledge(ACK_METHOD_FLAG)
    if interactive is None:
        interactive = stdin_is_interactive()
    if not interactive:
        return warning
    if emit is not None:
        for line in warning.render_lines():
            emit(line)
    ask = prompt or input
    try:
        answer = ask(
            f"Type 'yes' to acknowledge the {warning.tier_label} risk and continue: "
        )
    except (EOFError, KeyboardInterrupt):
        return warning
    if (answer or "").strip().lower() == "yes":
        return warning.acknowledge(ACK_METHOD_PROMPT)
    return warning


__all__ = [
    "ACCEPT_RISK_FLAG",
    "ACK_METHOD_FLAG",
    "ACK_METHOD_PROMPT",
    "ADMITTED_TIERS",
    "RISK_ACK_BLOCKER_PREFIX",
    "RiskWarning",
    "TIER_LABELS",
    "requires_acknowledgement",
    "resolve_acknowledgement",
    "stdin_is_interactive",
    "tier_label",
    "warning_for_row",
]
