# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""XIL persistent-install preflight gates G5 / G6 / G7 (Phase 4H, 2026-05-15).

These three gates were introduced by the 2026-05-15 XIL flash QA report
(`internal review notes`, sections Q5/Q6/Q7) and are
specific to the am2/XIL Antminer S19j Pro install path. They sit
alongside the existing corruption-prevention gates (G1-G4) and the W8.2
circuit-profile / W13.B7 SKU-PSU gates -- same host-side ``run_preflight``
pipeline, same ``PreflightCheck`` vocabulary, same ``--accept-*`` override
pattern.

Gate summary
============

G5  PSU-config declaration must match baked target config.
    Operator declares ``--psu-config={loki,override}``. The bake target
    (configured via the package manifest's ``psu_config_mode`` hint or
    the per-target lab config under ``/etc/dcentos/psu_config``) must
    match the declared mode. If the operator says ``loki`` but the
    package was baked with ``override``, the rail will self-disable in
    ~30 s with no heartbeat thread to keep it up -- silently bricks the
    first mining attempt. Refuse install if they disagree.

G6  Partial-yield install floor.
    XIL currently runs 28/126 chips (~22% yield). DCENT_OS contract is
    "support what we test"; lab-only flashes are allowed only with the
    explicit ``--accept-partial-yield-lab-only`` flag until Phase 3B
    closes the chain count. The threshold is the same number consumed by
    S99verify's V7 check (``/etc/dcentos/partial_yield_floor``,
    default 22 chips).

G7  AC-cycle-recovery proof gate.
    Per QA Q5, "AC cycle per attempt" is a production-blocking class
    defect. Refuse persistent flash unless Phase 3A is closed: a marker
    file ``/etc/dcentos/ac_recovery_proven`` exists with a manifest
    entry recording 5 consecutive sustained mining runs without AC,
    OR the operator explicitly invokes
    ``--accept-ac-cycle-per-attempt-lab-only``.

All three gates are AM2-XIL-specific by default. They activate only when
the planner has classified the board as am2/Zynq running a S19j Pro
profile (``am2-s19jpro-zynq``). Other platforms are not gated by these
checks.

Override flags
==============

``--psu-config={loki,override}``                    (G5; mandatory declaration)
``--accept-partial-yield-lab-only``                 (G6 override)
``--accept-ac-cycle-per-attempt-lab-only``          (G7 override)

Live evidence
=============

2026-05-15 XIL first-shares run produced 20 accepted shares with
``[power.psu_override] enabled=true model=APW3 voltage_v=12.8`` AND the
Loki board physically installed. The QA report flags this combination
as the precise failure mode G5 prevents: "psu.model says APW12 but
[power.psu_override] is enabled -- if this unit actually has a smart
APW12/APW121215a it will self-disable the rail in ~30 s with no
heartbeat" (dcentrald log warning, 2026-05-15T04:29:43Z).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Literal, Optional

from dcent_toolbox.core.preflight import PreflightCheck, Severity


# Platform classification: G5/G6/G7 are AM2-XIL-only. The S19j Pro Zynq
# am2 board_target is the trigger.
AM2_XIL_BOARD_TARGETS: frozenset[str] = frozenset({
    "am2-s19jpro-zynq",
    # If we ever introduce a second am2 XIL-class variant target it goes
    # here too. Do NOT add am3-bb-s19jpro (different board family) or
    # amlogic-s19j (different SoC).
})


# 'bare-apw3' is a UX synonym for 'override'; see _normalize_psu_config_mode.
PsuConfigMode = Literal["loki", "override", "bare-apw3"]
VALID_PSU_CONFIG_MODES: frozenset[str] = frozenset({"loki", "override", "bare-apw3"})


def _normalize_psu_config_mode(mode: Optional[str]) -> Optional[str]:
    """Normalize the Wave-23 UX synonym ``"bare-apw3"`` to the
    canonical ``"override"`` value used for G5 matching.

    ``None`` passes through unchanged so the caller can distinguish
    "not declared" from "declared as a known value". Unknown values
    pass through unchanged so the caller still emits the canonical
    "invalid value" BLOCKER with the original spelling for operator
    error feedback.
    """
    if mode is None:
        return None
    if mode == "bare-apw3":
        return "override"
    return mode


# Marker file produced once Phase 3A closes (5 consecutive sustained
# in-software re-init cycles without AC). The file is consumed by G7 as
# proof that the AC-cycle-per-attempt blocker is closed for the target
# binary + config combination.
AC_RECOVERY_MARKER_PATH = "/etc/dcentos/ac_recovery_proven"

# Threshold for G6: minimum unique BM1362 chip replies the runtime must
# show before a persistent flash is permitted. XIL lab-only posture
# accepts 22 chips (the 28/126 first-shares run, less a safety margin).
# Once a 2nd XIL bench unit lands the floor will be raised in this
# module + the S99verify config in lockstep.
DEFAULT_PARTIAL_YIELD_FLOOR_CHIPS: int = 22

# Where the planner expects the package's PSU mode hint to live on the
# target. Lab images bake this into /etc/dcentos/psu_config; the package
# manifest also exposes it via the ``psu_config_mode`` key (consumed by
# the planner if present).
TARGET_PSU_CONFIG_PATH = "/etc/dcentos/psu_config"


@dataclass(frozen=True)
class XilInstallGateInputs:
    """Inputs to G5/G6/G7. Kept narrow so this module is unit-testable
    without dragging in the full ``InstallPlan`` shape."""

    board_target: str
    """Detected board_target (e.g. ``"am2-s19jpro-zynq"``)."""

    declared_psu_config: Optional[str]
    """CLI value of ``--psu-config``. None when the operator didn't
    declare. None on a non-XIL target is fine; on an XIL target it is
    a BLOCKER."""

    target_psu_config: Optional[str]
    """Baked PSU mode the package or target image expects. None when the
    package didn't declare. On an XIL target, None is treated as the
    legacy/historical default (``"loki"``) because the XIL first-shares
    run kept the Loki board physically installed."""

    runtime_unique_chip_replies: Optional[int]
    """Live ``unique_chip_replies`` reported by the most recent runtime
    proof of this exact binary. None when no runtime proof has been
    captured."""

    partial_yield_floor: int
    """Minimum chip count to permit a persistent flash. Defaults to
    DEFAULT_PARTIAL_YIELD_FLOOR_CHIPS when None is passed at
    construction (see ``build_inputs``)."""

    accept_partial_yield_lab_only: bool
    """CLI override for G6 (``--accept-partial-yield-lab-only``)."""

    ac_recovery_marker_present: bool
    """True iff ``/etc/dcentos/ac_recovery_proven`` exists (or whatever
    path the caller chose to check)."""

    accept_ac_cycle_per_attempt_lab_only: bool
    """CLI override for G7 (``--accept-ac-cycle-per-attempt-lab-only``)."""


def build_inputs(
    *,
    board_target: str,
    declared_psu_config: Optional[str],
    target_psu_config: Optional[str],
    runtime_unique_chip_replies: Optional[int],
    accept_partial_yield_lab_only: bool,
    accept_ac_cycle_per_attempt_lab_only: bool,
    partial_yield_floor: Optional[int] = None,
    ac_recovery_marker_path: Optional[str] = None,
) -> XilInstallGateInputs:
    """Build an ``XilInstallGateInputs`` from raw planner data.

    Encapsulates two file-system fall-back lookups so the call sites in
    ``install.py`` and tests stay simple:

    - ``partial_yield_floor`` defaults to
      ``DEFAULT_PARTIAL_YIELD_FLOOR_CHIPS`` (22 chips).
    - ``ac_recovery_marker_present`` is computed from
      ``ac_recovery_marker_path`` (defaults to
      ``AC_RECOVERY_MARKER_PATH``). Tests can pass a tmp path.

    The marker check is local-filesystem because Phase 3A's closure
    artifact ships with the package's lab build, not from the target
    miner -- the operator proves AC recovery on the bench unit, drops
    the marker into the package, and the planner reads it from the
    workstation that's running ``dcent install``.
    """

    floor = (
        partial_yield_floor
        if partial_yield_floor is not None
        else DEFAULT_PARTIAL_YIELD_FLOOR_CHIPS
    )
    marker_path = (
        ac_recovery_marker_path
        if ac_recovery_marker_path is not None
        else AC_RECOVERY_MARKER_PATH
    )
    try:
        marker_present = Path(marker_path).exists()
    except OSError:
        marker_present = False

    return XilInstallGateInputs(
        board_target=board_target,
        declared_psu_config=declared_psu_config,
        target_psu_config=target_psu_config,
        runtime_unique_chip_replies=runtime_unique_chip_replies,
        partial_yield_floor=floor,
        accept_partial_yield_lab_only=accept_partial_yield_lab_only,
        ac_recovery_marker_present=marker_present,
        accept_ac_cycle_per_attempt_lab_only=accept_ac_cycle_per_attempt_lab_only,
    )


def is_am2_xil_target(board_target: str) -> bool:
    """Return True iff the given board_target is gated by G5/G6/G7."""
    return board_target in AM2_XIL_BOARD_TARGETS


def check_g5_psu_config_declaration(
    inputs: XilInstallGateInputs,
) -> list[PreflightCheck]:
    """G5 -- PSU-config declaration must match baked target config.

    Behavior on non-XIL targets: silent (returns []).
    """
    if not is_am2_xil_target(inputs.board_target):
        return []

    declared = inputs.declared_psu_config
    target = inputs.target_psu_config

    if declared is None:
        return [
            PreflightCheck(
                Severity.BLOCKER,
                "G5: PSU configuration not declared",
                (
                    "AM2/XIL install requires the operator to declare the PSU "
                    "configuration via --psu-config={loki,override}. The Loki "
                    "Mod (APW3 @ ~12.8V + Loki board spoofing APW12 telemetry) "
                    "and the PSU override (APW3 with [power.psu_override] "
                    "enabled, no Loki board) take different code paths in the "
                    "am2 hybrid Phase 0 -- mixing them silently bricks the "
                    "first mining attempt (~30 s rail self-disable with no "
                    "heartbeat)."
                ),
            )
        ]

    declared_norm = declared.strip().lower()
    if declared_norm not in VALID_PSU_CONFIG_MODES:
        return [
            PreflightCheck(
                Severity.BLOCKER,
                f"G5: invalid --psu-config value '{declared}'",
                (
                    f"Valid values: {sorted(VALID_PSU_CONFIG_MODES)}. "
                    "loki = Loki board physically installed (smart-APW12 "
                    "spoof); override = APW3 + [power.psu_override] with "
                    "no Loki board."
                ),
            )
        ]

    if target is None:
        # Conservative default: the XIL first-shares run kept the Loki
        # board in. If the package didn't declare, assume legacy ``loki``
        # mode so the planner can confirm the operator agrees.
        target_norm = "loki"
        legacy_note = " (package did not declare; defaulting to legacy 'loki')"
    else:
        target_norm = target.strip().lower()
        legacy_note = ""

    if target_norm not in VALID_PSU_CONFIG_MODES:
        return [
            PreflightCheck(
                Severity.BLOCKER,
                f"G5: invalid target PSU configuration '{target}'",
                (
                    f"Valid values: {sorted(VALID_PSU_CONFIG_MODES)}. "
                    "Check the package manifest's psu_config_mode field "
                    f"or {TARGET_PSU_CONFIG_PATH} on the target."
                ),
            )
        ]

    # Normalize the Wave-23 UX synonym ``bare-apw3`` -> canonical
    # ``override`` BEFORE the mismatch comparison so a bare-APW3
    # declaration matches an ``override``-baked manifest (and vice
    # versa). The diagnostic messages stay in canonical terms.
    declared_canonical = _normalize_psu_config_mode(declared_norm)
    target_canonical = _normalize_psu_config_mode(target_norm)

    if declared_canonical != target_canonical:
        return [
            PreflightCheck(
                Severity.BLOCKER,
                "G5: declared PSU config does not match target",
                (
                    f"Operator declared '--psu-config={declared_norm}' but the "
                    f"target/package is configured for '{target_norm}'"
                    f"{legacy_note}. The Loki Mod and PSU override paths are "
                    "mutually exclusive at runtime -- mixing them ends in a "
                    "rail self-disable. Re-bake the package with the matching "
                    "psu_config_mode OR re-invoke install with the matching "
                    "--psu-config value (Wave-23: 'bare-apw3' is the UX "
                    "synonym for 'override' if your package was baked with "
                    "the canonical term)."
                ),
            )
        ]

    return [
        PreflightCheck(
            Severity.INFO,
            "G5: PSU configuration declaration matches target",
            f"Both sides agree on '{declared_canonical}'.",
        )
    ]


def check_g6_partial_yield_floor(
    inputs: XilInstallGateInputs,
) -> list[PreflightCheck]:
    """G6 -- partial-yield floor.

    Refuses install when the runtime proof yielded fewer chips than the
    configured floor AND the operator did not pass the lab-only override.

    No runtime evidence at all is also a BLOCKER (refuse to flash a
    binary that hasn't proven a chip count on this exact unit).
    """
    if not is_am2_xil_target(inputs.board_target):
        return []

    yield_ = inputs.runtime_unique_chip_replies
    floor = inputs.partial_yield_floor
    override = inputs.accept_partial_yield_lab_only

    if yield_ is None:
        if override:
            return [
                PreflightCheck(
                    Severity.WARNING,
                    "G6: no runtime yield proof (overridden)",
                    (
                        "No runtime proof of unique_chip_replies for this "
                        "binary on this unit. Override "
                        "--accept-partial-yield-lab-only is set -- proceeding "
                        "without yield evidence (lab/research only)."
                    ),
                )
            ]
        return [
            PreflightCheck(
                Severity.BLOCKER,
                "G6: no runtime yield proof",
                (
                    "No runtime proof of unique_chip_replies has been captured "
                    "for this binary on this unit. Persistent flash requires "
                    "either a runtime proof at >= "
                    f"{floor} chips, or --accept-partial-yield-lab-only "
                    "(lab/research only). See QA report Q6."
                ),
            )
        ]

    if yield_ >= floor:
        return [
            PreflightCheck(
                Severity.INFO,
                "G6: partial-yield floor satisfied",
                f"unique_chip_replies={yield_} >= floor={floor}",
            )
        ]

    if override:
        return [
            PreflightCheck(
                Severity.WARNING,
                "G6: partial-yield below floor (overridden)",
                (
                    f"unique_chip_replies={yield_} < floor={floor}. "
                    "Override --accept-partial-yield-lab-only is set -- "
                    "proceeding (lab/research only). The supported install "
                    "posture is still blocked until the chain count is "
                    "closed."
                ),
            )
        ]

    return [
        PreflightCheck(
            Severity.BLOCKER,
            "G6: partial-yield below floor",
            (
                f"unique_chip_replies={yield_} < floor={floor}. Persistent "
                "flash is refused until either the runtime closes the chain "
                "count (Phase 3B per QA Q6) or the operator passes "
                "--accept-partial-yield-lab-only (lab/research only)."
            ),
        )
    ]


def check_g7_ac_recovery_proof(
    inputs: XilInstallGateInputs,
) -> list[PreflightCheck]:
    """G7 -- AC-cycle-recovery proof.

    Phase 3A closes when 5 consecutive sustained mining runs are
    observed without an AC cycle (per QA Q5). The closure artifact is
    a marker file shipped with the lab package; the planner consumes
    it locally. Without the marker AND without the explicit lab-only
    override, persistent flash is refused.
    """
    if not is_am2_xil_target(inputs.board_target):
        return []

    marker = inputs.ac_recovery_marker_present
    override = inputs.accept_ac_cycle_per_attempt_lab_only

    if marker:
        return [
            PreflightCheck(
                Severity.INFO,
                "G7: AC-recovery proof present",
                (
                    f"Marker file {AC_RECOVERY_MARKER_PATH} indicates Phase "
                    "3A is closed (5 consecutive in-software re-init cycles "
                    "without AC produced accepted shares)."
                ),
            )
        ]

    if override:
        return [
            PreflightCheck(
                Severity.WARNING,
                "G7: AC-recovery proof missing (overridden)",
                (
                    "Phase 3A is not closed for this binary "
                    f"(no {AC_RECOVERY_MARKER_PATH} marker). Override "
                    "--accept-ac-cycle-per-attempt-lab-only is set -- "
                    "proceeding (lab/research only). Every Stratum "
                    "disconnect / thermal fail-closed / config push will "
                    "require an operator AC cycle until Phase 3A closes."
                ),
            )
        ]

    return [
        PreflightCheck(
            Severity.BLOCKER,
            "G7: AC-recovery proof missing",
            (
                "Phase 3A is not closed for this binary -- no marker file "
                f"at {AC_RECOVERY_MARKER_PATH}. AC-cycle-per-attempt is a "
                "production-blocking class defect (QA report Q5): unattended "
                "fleet mode is impossible, first-boot recovery is gated on "
                "AC, OTA / sysupgrade is impossible. Refuse persistent "
                "flash until either Phase 3A closes (5 consecutive sustained "
                "mining runs, no AC) or operator passes "
                "--accept-ac-cycle-per-attempt-lab-only (lab/research only)."
            ),
        )
    ]


def run_xil_install_gates(
    inputs: XilInstallGateInputs,
) -> list[PreflightCheck]:
    """Run G5 + G6 + G7 in order. Returns all checks (BLOCKER, WARNING,
    INFO). On non-XIL targets, returns an empty list.
    """
    out: list[PreflightCheck] = []
    out.extend(check_g5_psu_config_declaration(inputs))
    out.extend(check_g6_partial_yield_floor(inputs))
    out.extend(check_g7_ac_recovery_proof(inputs))
    return out


def has_blockers(checks: Iterable[PreflightCheck]) -> bool:
    return any(c.severity == Severity.BLOCKER for c in checks)
