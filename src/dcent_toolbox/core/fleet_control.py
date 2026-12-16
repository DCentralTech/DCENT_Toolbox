"""Fleet remote-control plans — pause / resume / scaling-reset (E5, round-5).

The ePIC 0.18.1 acquisition's §4.2 item 3 (its E5 parity gap): remote
control commands ``config --pause`` / ``--resume`` / ``--scaling-reset``
("Pause mining on detected miners whose backend supports it"). This module
is OUR desk-side version: a pure planner that expands a fleet-control
request over targets into a typed, testable plan of per-device operations
— the same honesty model as every fleet rail here (the plan names exactly
what would run; execution stays with the gated fleet-batch runner).

Backend-capability law (the acquisition's own wording: "whose backend
supports it"): each operation declares which firmware classes implement
it. The DCENT daemon's REAL pause/resume surface is the management-only
``mining.enabled`` config write (``POST /api/config``, rest.rs:6515 +
the handler at rest.rs:9980) — there is no dedicated mining/pause route.
``scaling_reset`` now rides the daemon's REAL scaling-reset route —
``POST /api/autotuner/scaling-reset`` (rest.rs:6731-6734, handler
``post_autotuner_scaling_reset`` at rest/late.rs:20655, added in commit
``413b6f68f``). Its semantics are exactly the daemon's set-default
operation: reset the active autotuner target to the default (live
hashrate → saved-profile sum → 120.0 TH/s family default, persisted as
``TunerMode::HashrateTarget`` and dispatched over the live autotuner
command channel). The DPS walker is stateless (increment/decrement read
the persisted target as the walk position), so that one write clears
every scaling step. Scope guard (ADV-S17-02, 2026-11-05 round-5 armada
red-team): on a unit whose PERSISTED ``tuner_mode`` is Manual, Heater,
or PowerTarget the daemon route REFUSES with 409
``scaling_reset_scope_refused`` before any persist — the reset write
would silently replace that operator-authored operating point (and zero
its watts field) — so a fleet-wide scaling-reset never clobbers a
Manual point; the operator moves such a mode explicitly
(``PUT /api/autotuner/active``) instead. The route never touches power
calibration, tuned profiles, or the (never-driven) DPS governor. Before
that route existed this planner honestly supported NO
backend for the operation rather than inventing a call. On COMPETITOR
backends every operation is emitted as ``unsupported`` per device —
never a silent no-op, never a best-effort guess.

PAUSE SAFETY (the campaign's thermal law): pause keeps fans at the
configured curve — the daemon's management-only state is full-fan by
construction; the plan REFUSES a pause request carrying a fan-derate
hint (no such parameter exists in this API and none may be added without
the thermal review).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from dcent_toolbox.core.fleet_batch import BatchTarget

__all__ = [
    "CONTROL_OPERATIONS",
    "ControlOperation",
    "FleetControlError",
    "DeviceControlStep",
    "FleetControlPlan",
    "plan_fleet_control",
]

CONTROL_OPERATIONS = ("pause", "resume", "scaling_reset")

#: Which firmware classes implement each operation (the backend-supports-it
#: law). "dcentos" is the daemon surface; competitor classes are honestly
#: unsupported until a per-class evidence row lands. scaling_reset unlocked
#: for dcentos by the real daemon route ``POST /api/autotuner/scaling-reset``
#: (commit 413b6f68f — see module docstring for the exact reset semantics).
_OPERATION_BACKENDS: dict[str, frozenset[str]] = {
    "pause": frozenset({"dcentos"}),
    "resume": frozenset({"dcentos"}),
    "scaling_reset": frozenset({"dcentos"}),
}

#: The per-device operation each control maps to on a supported backend —
#: the daemon's REAL surface, grep-verified against rest.rs: pause/resume
#: are one typed config write each (POST /api/config, the mining.enabled
#: handler at rest.rs:9980); scaling_reset is the daemon's own autotuner
#: scaling-reset route (rest.rs:6731-6734, handler post_autotuner_scaling_reset
#: in rest/late.rs). No other route may appear here without the same
#: verification.
_DEVICE_ACTIONS: dict[str, str] = {
    "pause": 'POST /api/config {"mining": {"enabled": false}}',
    "resume": 'POST /api/config {"mining": {"enabled": true}}',
    "scaling_reset": "POST /api/autotuner/scaling-reset",
}


class FleetControlError(ValueError):
    """Refusal from the fleet-control planner."""


@dataclass(frozen=True)
class DeviceControlStep:
    target_ip: str
    label: str
    operation: str
    action: str            # the exact device call, or "" when unsupported
    supported: bool
    reason: str = ""


@dataclass(frozen=True)
class FleetControlPlan:
    operation: str
    steps: tuple[DeviceControlStep, ...]
    supported_count: int
    unsupported_count: int
    manifest: Mapping[str, Any]


def plan_fleet_control(
    operation: str,
    targets: Sequence[BatchTarget],
) -> FleetControlPlan:
    """Expand one control operation over the fleet into per-device steps.

    ``operation`` is one of :data:`CONTROL_OPERATIONS`. Each target's
    ``firmware_class`` decides support ("" — unclassified — is honestly
    UNSUPPORTED for control: the class must be pinned before a device may
    be commanded; guessing a backend would be exactly the no-op lie the
    acquisition's wording forbids).
    """
    if operation not in CONTROL_OPERATIONS:
        raise FleetControlError(
            f"unknown control operation {operation!r} (known: {', '.join(CONTROL_OPERATIONS)})"
        )
    if not targets:
        raise FleetControlError("a control plan requires at least one target")
    if len(targets) > 4096:
        raise FleetControlError("a control plan is bounded at 4096 targets")

    steps: list[DeviceControlStep] = []
    seen_ips: set[str] = set()
    for target in targets:
        if target.ip in seen_ips:
            raise FleetControlError(f"duplicate target ip: {target.ip}")
        seen_ips.add(target.ip)
        firmware_class = (target.firmware_class or "").strip().lower()
        supported = firmware_class in _OPERATION_BACKENDS[operation]
        if supported:
            steps.append(DeviceControlStep(
                target_ip=target.ip,
                label=target.with_label(),
                operation=operation,
                action=_DEVICE_ACTIONS[operation],
                supported=True,
                reason=f"firmware_class={firmware_class} implements {operation}",
            ))
        else:
            if not firmware_class:
                missing = "unclassified target"
            else:
                missing = (
                    f"firmware_class={firmware_class} does not implement {operation}"
                )
            steps.append(DeviceControlStep(
                target_ip=target.ip,
                label=target.with_label(),
                operation=operation,
                action="",
                supported=False,
                reason=missing,
            ))

    supported_count = sum(1 for step in steps if step.supported)
    manifest = {
        "schema": "dcentos.fleet-control-plan.v1",
        "operation": operation,
        "targets": len(steps),
        "supported": supported_count,
        "unsupported": len(steps) - supported_count,
        "device_actions": sorted({step.action for step in steps if step.supported}),
        "authorizes_execution": False,
        "execution_note": (
            "the plan names exactly what would run; execution stays with the "
            "gated fleet-batch runner (typed ack, per-device receipts)"
        ),
        "pause_safety": (
            "pause keeps the full fan curve (the daemon's management-only state); "
            "no fan-derate parameter exists in this API and none may be added "
            "without the thermal review"
        ) if operation == "pause" else "",
    }
    return FleetControlPlan(
        operation=operation,
        steps=tuple(steps),
        supported_count=supported_count,
        unsupported_count=len(steps) - supported_count,
        manifest=manifest,
    )
