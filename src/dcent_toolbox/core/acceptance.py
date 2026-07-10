# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Acceptance runner — one PASS/FAIL verdict for a device.

The mission's headline lifecycle surface is "connect device, run command,
PASS or FAIL". The individual verdicts already exist across the toolbox — a
health score (``diagnostics.deep_diag``), an anomaly report
(``core.forensics``), a mining-proof verdict (``core.verifier``), and live
telemetry (``MinerStatus`` from a backend) — but nothing folds them into a
single go/no-go answer with per-device-class expectations.

This module is that fold. :func:`run_acceptance` is a PURE function: it takes an
:class:`AcceptanceInputs` bundle of already-collected artifacts and composes
them into an :class:`AcceptanceReport` with an overall verdict. No device
contact, no I/O — it is fully deterministic and drivable from fixtures or the
device simulator. A thin collector (the ``dcent accept`` CLI) gathers the
artifacts; the composition and the verdict live here so the TUI, ``serve``,
``recover`` and any future caller share one honest definition of "accepted".

Inputs are duck-typed (an object with ``.health_score`` / ``.severity_counts`` /
``.status`` etc.) so this module stays decoupled from the concrete engine types
and trivially testable. A missing artifact yields a SKIP (not a silent PASS) —
we never fabricate a green check from absent evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, List, Optional


class AcceptanceStatus(str, Enum):
    """Outcome of one acceptance check and of the run overall."""

    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    SKIP = "skip"      # not applicable / no evidence collected
    UNKNOWN = "unknown"

    @property
    def _rank(self) -> int:
        # Higher = worse. FAIL dominates the overall verdict; SKIP/UNKNOWN never
        # do (absence of evidence is not a failure, but also not a pass).
        return {"pass": 1, "warn": 2, "fail": 3, "skip": 0, "unknown": 0}[self.value]


@dataclass(frozen=True)
class AcceptanceCheck:
    """A single named acceptance gate result."""

    id: str
    title: str
    status: AcceptanceStatus
    detail: str = ""
    source: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "status": self.status.value,
            "detail": self.detail,
            "source": self.source,
        }


@dataclass(frozen=True)
class AcceptanceProfile:
    """Per-device-class expectations for an acceptance run.

    ``required`` check ids that come back SKIP (no evidence) are downgraded to
    WARN — a device class that is *supposed* to prove mining should not pass
    silently just because the mining artifact was never collected.
    """

    name: str
    temp_ceiling_c: float = 95.0
    min_health_score: int = 60
    warn_health_score: int = 85
    required: frozenset = frozenset()
    #: When True, a clean PASS requires positive accepted-share OR mining-proof
    #: evidence (a self-reported hashrate is not proof of accepted work). Absent
    #: both, the verdict caps at WARN. Set on device classes that prove mining.
    require_mining_evidence: bool = False


# ESP/Bitaxe run hotter by design and have no NAND/FPGA/mining-proof artifacts.
_PROFILE_ESP = AcceptanceProfile(
    name="esp",
    temp_ceiling_c=75.0,
    min_health_score=50,
    warn_health_score=70,
    required=frozenset({"reachable", "hashrate", "thermal"}),
    require_mining_evidence=True,
)
# Antminer-class: full set, mining proof matters.
_PROFILE_ANTMINER = AcceptanceProfile(
    name="antminer",
    temp_ceiling_c=95.0,
    min_health_score=60,
    warn_health_score=85,
    required=frozenset({"reachable", "hashrate", "thermal"}),
    require_mining_evidence=True,
)
_PROFILE_GENERIC = AcceptanceProfile(name="generic", required=frozenset({"reachable"}))


def profile_for(board_family: str = "", firmware: str = "") -> AcceptanceProfile:
    """Select the acceptance profile for a device class (spine board_family)."""
    fam = (board_family or "").lower()
    fw = (firmware or "").lower()
    if fam.startswith("esp32") or fw == "bitaxe":
        return _PROFILE_ESP
    if fam.startswith(("am1", "am2", "am3", "amlogic", "cv1835", "bcb100")):
        return _PROFILE_ANTMINER
    return _PROFILE_GENERIC


@dataclass
class AcceptanceInputs:
    """Everything the pure runner needs, already collected. All optional."""

    target: str = ""
    board_family: str = ""
    board_target: str = ""
    firmware: str = ""
    #: live telemetry (MinerStatus-shaped: hashrate_ghs/accepted/rejected/
    #: hw_errors/temps/fan_speeds/power_w).
    miner_status: Any = None
    #: DeepDiagResult-shaped (has .health_score, .dead_fans, .failures).
    deep_diag: Any = None
    #: AnomalyReport-shaped (has .severity_counts, .findings).
    forensics: Any = None
    #: MiningProofVerification-shaped (has .status with .value proven/partial/…).
    mining_proof: Any = None


@dataclass
class AcceptanceReport:
    """Composed verdict over a device's acceptance checks."""

    target: str
    profile: str
    checks: List[AcceptanceCheck] = field(default_factory=list)
    board_family: str = ""
    board_target: str = ""
    schema_version: int = 1

    @property
    def verdict(self) -> AcceptanceStatus:
        graded = [c for c in self.checks if c.status._rank > 0]
        if not graded:
            return AcceptanceStatus.UNKNOWN
        worst = max(c.status._rank for c in graded)
        for status in (AcceptanceStatus.FAIL, AcceptanceStatus.WARN, AcceptanceStatus.PASS):
            if status._rank == worst:
                return status
        return AcceptanceStatus.UNKNOWN

    @property
    def passed(self) -> bool:
        """True only for a clean PASS (WARN is not a pass)."""
        return self.verdict is AcceptanceStatus.PASS

    @property
    def counts(self) -> dict:
        out = {s.value: 0 for s in AcceptanceStatus}
        for c in self.checks:
            out[c.status.value] += 1
        return out

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "kind": "acceptance_report",
            "target": self.target,
            "profile": self.profile,
            "board_family": self.board_family,
            "board_target": self.board_target,
            "verdict": self.verdict.value,
            "passed": self.passed,
            "counts": self.counts,
            "checks": [c.to_dict() for c in self.checks],
        }


# ── individual check builders (pure; return None when not applicable) ──────
def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _check_reachable(inp: AcceptanceInputs, _p: AcceptanceProfile) -> AcceptanceCheck:
    have = any(x is not None for x in (inp.miner_status, inp.deep_diag, inp.forensics, inp.mining_proof))
    if have:
        return AcceptanceCheck("reachable", "Device reachable / telemetry present",
                               AcceptanceStatus.PASS, "at least one artifact collected", "collector")
    return AcceptanceCheck("reachable", "Device reachable / telemetry present",
                           AcceptanceStatus.FAIL, "no telemetry could be collected", "collector")


def _check_hashrate(inp: AcceptanceInputs, _p: AcceptanceProfile) -> Optional[AcceptanceCheck]:
    if inp.miner_status is None:
        return None
    ghs = _num(getattr(inp.miner_status, "hashrate_ghs", 0.0))
    if ghs > 0:
        return AcceptanceCheck("hashrate", "Hashing", AcceptanceStatus.PASS,
                               f"{ghs:.1f} GH/s", "miner_status")
    return AcceptanceCheck("hashrate", "Hashing", AcceptanceStatus.FAIL,
                           "0 GH/s — not mining", "miner_status")


def _check_shares(inp: AcceptanceInputs, _p: AcceptanceProfile) -> Optional[AcceptanceCheck]:
    if inp.miner_status is None:
        return None
    accepted = int(_num(getattr(inp.miner_status, "accepted", 0)))
    rejected = int(_num(getattr(inp.miner_status, "rejected", 0)))
    total = accepted + rejected
    if total == 0:
        return AcceptanceCheck("shares", "Pool shares", AcceptanceStatus.SKIP,
                               "no shares submitted yet", "miner_status")
    reject_pct = 100.0 * rejected / total
    if reject_pct > 10.0:
        return AcceptanceCheck("shares", "Pool shares", AcceptanceStatus.FAIL,
                               f"{reject_pct:.1f}% rejected ({rejected}/{total})", "miner_status")
    if reject_pct > 3.0:
        return AcceptanceCheck("shares", "Pool shares", AcceptanceStatus.WARN,
                               f"{reject_pct:.1f}% rejected ({rejected}/{total})", "miner_status")
    return AcceptanceCheck("shares", "Pool shares", AcceptanceStatus.PASS,
                           f"{accepted} accepted, {reject_pct:.1f}% rejected", "miner_status")


def _check_hw_errors(inp: AcceptanceInputs, _p: AcceptanceProfile) -> Optional[AcceptanceCheck]:
    if inp.miner_status is None:
        return None
    hw = int(_num(getattr(inp.miner_status, "hw_errors", 0)))
    if hw <= 0:
        return None
    accepted = int(_num(getattr(inp.miner_status, "accepted", 0)))
    denom = hw + accepted
    rate = 100.0 * hw / denom if denom else 100.0
    # Conservative WARN-max (hw_error accounting is firmware-specific): a device
    # claiming a hashrate while producing errors with no accepted shares, or a
    # high error share, is not a clean PASS.
    if accepted == 0 and hw > 100:
        return AcceptanceCheck("hw_errors", "Hardware errors", AcceptanceStatus.WARN,
                               f"{hw} hw errors with 0 accepted shares", "miner_status")
    if rate > 20.0:
        return AcceptanceCheck("hw_errors", "Hardware errors", AcceptanceStatus.WARN,
                               f"{rate:.0f}% hardware-error share ({hw} errors)", "miner_status")
    return AcceptanceCheck("hw_errors", "Hardware errors", AcceptanceStatus.PASS,
                           f"{hw} hw errors ({rate:.1f}%)", "miner_status")


def _check_thermal(inp: AcceptanceInputs, p: AcceptanceProfile) -> Optional[AcceptanceCheck]:
    temps: list = []
    if inp.miner_status is not None:
        temps = [t for t in (getattr(inp.miner_status, "temps", None) or []) if _num(t) > 0]
    if not temps and inp.deep_diag is not None:
        temps = [t for t in (getattr(inp.deep_diag, "board_temps", None) or []) if _num(t) > 0]
    if not temps:
        return None
    hot = max(_num(t) for t in temps)
    if hot >= p.temp_ceiling_c:
        return AcceptanceCheck("thermal", "Thermals", AcceptanceStatus.FAIL,
                               f"{hot:.1f}°C ≥ ceiling {p.temp_ceiling_c:.0f}°C", "thermal")
    if hot >= p.temp_ceiling_c - 10.0:
        return AcceptanceCheck("thermal", "Thermals", AcceptanceStatus.WARN,
                               f"{hot:.1f}°C approaching ceiling {p.temp_ceiling_c:.0f}°C", "thermal")
    return AcceptanceCheck("thermal", "Thermals", AcceptanceStatus.PASS,
                           f"max {hot:.1f}°C", "thermal")


def _check_fans(inp: AcceptanceInputs, _p: AcceptanceProfile) -> Optional[AcceptanceCheck]:
    dead = getattr(inp.deep_diag, "dead_fans", None) if inp.deep_diag is not None else None
    if dead is not None:
        if dead > 0:
            return AcceptanceCheck("fans", "Cooling", AcceptanceStatus.FAIL,
                                   f"{dead} dead fan(s)", "deep_diag")
        return AcceptanceCheck("fans", "Cooling", AcceptanceStatus.PASS, "all fans spinning", "deep_diag")
    if inp.miner_status is not None:
        fans = getattr(inp.miner_status, "fan_speeds", None) or []
        if not fans:
            return None
        zero = [f for f in fans if _num(f) == 0]
        spinning = [f for f in fans if _num(f) > 0]
        # A stopped fan alongside spinning ones is a SEIZED fan — the spinning
        # peers prove the board should be cooling (mirrors deep_diag.assess_fans).
        # This is a thermal-runaway hazard; a partial fan death must not PASS.
        if zero and spinning:
            return AcceptanceCheck("fans", "Cooling", AcceptanceStatus.FAIL,
                                   f"{len(zero)} of {len(fans)} fan(s) stopped while others spin (seized)",
                                   "miner_status")
        if zero and not spinning:
            return AcceptanceCheck("fans", "Cooling", AcceptanceStatus.FAIL,
                                   "all fans reporting 0 RPM", "miner_status")
        return AcceptanceCheck("fans", "Cooling", AcceptanceStatus.PASS,
                               f"{len(spinning)} fan(s) spinning", "miner_status")
    return None


def _check_health_score(inp: AcceptanceInputs, p: AcceptanceProfile) -> Optional[AcceptanceCheck]:
    if inp.deep_diag is None:
        return None
    score = getattr(inp.deep_diag, "health_score", None)
    if score is None:
        return None
    score = int(score)
    if score < p.min_health_score:
        return AcceptanceCheck("health", "Hardware health score", AcceptanceStatus.FAIL,
                               f"{score}/100 (< {p.min_health_score})", "deep_diag")
    if score < p.warn_health_score:
        return AcceptanceCheck("health", "Hardware health score", AcceptanceStatus.WARN,
                               f"{score}/100 (< {p.warn_health_score})", "deep_diag")
    return AcceptanceCheck("health", "Hardware health score", AcceptanceStatus.PASS,
                           f"{score}/100", "deep_diag")


def _check_forensics(inp: AcceptanceInputs, _p: AcceptanceProfile) -> Optional[AcceptanceCheck]:
    if inp.forensics is None:
        return None
    counts = getattr(inp.forensics, "severity_counts", None) or {}
    crit = int(counts.get("critical", 0))
    high = int(counts.get("high", 0))
    med = int(counts.get("medium", 0))
    if crit:
        return AcceptanceCheck("forensics", "Anomaly scan", AcceptanceStatus.FAIL,
                               f"{crit} critical, {high} high anomaly finding(s)", "forensics")
    if high:
        return AcceptanceCheck("forensics", "Anomaly scan", AcceptanceStatus.WARN,
                               f"{high} high, {med} medium anomaly finding(s)", "forensics")
    if med:
        return AcceptanceCheck("forensics", "Anomaly scan", AcceptanceStatus.WARN,
                               f"{med} medium anomaly finding(s)", "forensics")
    return AcceptanceCheck("forensics", "Anomaly scan", AcceptanceStatus.PASS,
                           "no significant anomalies", "forensics")


def _check_mining_proof(inp: AcceptanceInputs, _p: AcceptanceProfile) -> Optional[AcceptanceCheck]:
    if inp.mining_proof is None:
        return None
    status = getattr(inp.mining_proof, "status", None)
    value = getattr(status, "value", status)
    mapping = {
        "proven": (AcceptanceStatus.PASS, "cold-boot mining proof green"),
        "partial": (AcceptanceStatus.WARN, "Phase-4H passed, some V1..V14 failed"),
        "failed": (AcceptanceStatus.FAIL, "mining-proof check failed"),
        "unverifiable": (AcceptanceStatus.SKIP, "proof artifact missing/malformed"),
    }
    acc_status, detail = mapping.get(str(value), (AcceptanceStatus.SKIP, f"proof status {value}"))
    return AcceptanceCheck("mining_proof", "Mining proof", acc_status, detail, "verifier")


def _check_mining_evidence(inp: AcceptanceInputs, p: AcceptanceProfile) -> Optional[AcceptanceCheck]:
    """Require positive share OR mining-proof evidence for a clean PASS.

    A self-reported ``hashrate_ghs`` is the miner's own claim, not proof of
    accepted work. For device classes that are supposed to prove mining, a
    clean PASS must be backed by at least one accepted pool share OR a green
    cold-boot mining proof. Absent both we cap at WARN — never a green go — so
    the verdict never claims more than the evidence supports.
    """
    if not p.require_mining_evidence:
        return None
    accepted = 0
    if inp.miner_status is not None:
        accepted = int(_num(getattr(inp.miner_status, "accepted", 0)))
    proof_proven = False
    if inp.mining_proof is not None:
        status = getattr(inp.mining_proof, "status", None)
        proof_proven = str(getattr(status, "value", status)) == "proven"
    if accepted > 0:
        return AcceptanceCheck("mining_evidence", "Mining evidence", AcceptanceStatus.PASS,
                               f"{accepted} accepted share(s)", "acceptance")
    if proof_proven:
        return AcceptanceCheck("mining_evidence", "Mining evidence", AcceptanceStatus.PASS,
                               "cold-boot mining proof green", "acceptance")
    return AcceptanceCheck("mining_evidence", "Mining evidence", AcceptanceStatus.WARN,
                           "no accepted shares or mining proof — self-reported hashrate is not proof of work",
                           "acceptance")


_CHECK_BUILDERS: List[Callable[[AcceptanceInputs, AcceptanceProfile], Optional[AcceptanceCheck]]] = [
    _check_reachable,
    _check_hashrate,
    _check_shares,
    _check_hw_errors,
    _check_thermal,
    _check_fans,
    _check_health_score,
    _check_forensics,
    _check_mining_proof,
    _check_mining_evidence,
]


def run_acceptance(
    inputs: AcceptanceInputs,
    profile: Optional[AcceptanceProfile] = None,
) -> AcceptanceReport:
    """Compose collected artifacts into one PASS/FAIL acceptance report.

    Pure and deterministic. A check whose input is absent is omitted (SKIP is
    only emitted where absence is itself meaningful). A REQUIRED check (per the
    device-class profile) that produced no result is added as a WARN so a device
    that should prove something never passes on missing evidence.
    """
    profile = profile or profile_for(inputs.board_family, inputs.firmware)
    checks: List[AcceptanceCheck] = []
    produced: set = set()
    for builder in _CHECK_BUILDERS:
        result = builder(inputs, profile)
        if result is not None:
            checks.append(result)
            produced.add(result.id)

    # Required checks that produced nothing → WARN (missing evidence, not a pass).
    for req in sorted(profile.required):
        if req not in produced:
            checks.append(AcceptanceCheck(
                req, f"{req} (required)", AcceptanceStatus.WARN,
                "required for this device class but no evidence collected", "profile",
            ))

    # An unidentified device class can never earn a CLEAN pass: the generic
    # profile applies the most-permissive thermal ceiling, so we cannot fully
    # vouch for it. Cap it at WARN — never a green go — instead of silently
    # grading an unknown unit against a lenient posture.
    if profile.name == "generic":
        checks.append(AcceptanceCheck(
            "device_class", "Device class", AcceptanceStatus.WARN,
            "device class unidentified — acceptance cannot fully vouch (generic profile)",
            "profile",
        ))

    return AcceptanceReport(
        target=inputs.target,
        profile=profile.name,
        checks=checks,
        board_family=inputs.board_family,
        board_target=inputs.board_target,
    )
