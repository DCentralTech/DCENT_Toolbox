# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Mining-proof post-install verifier (Phase 4H, 2026-05-15).

Closes the gap between "install completed" and "install produces
hashrate" — the gap that lets every milestone require manual log
inspection today.

Legacy `dcent install --verify` proves only two things:

  1. dcentrald PID is alive
  2. dashboard HTTP responds

Neither implies the chains enumerated, neither implies a nonce was
parsed, neither implies the pool accepted a share. Phase 4H closes this
by parsing the on-miner ``/tmp/s99verify.json`` artifact produced by
the Phase 4A S99verify V1..V14 cold-boot proof matrix and applying
three new time-budget checks:

  * Chain enum within 60s          (V7 floor)
  * First nonce within 120s        (V9 budget)
  * First accepted share within 180s (V10 budget)

Where Phase 4A on-miner thresholds are matched (V7 reads
``/etc/dcentos/partial_yield_floor``; V9/V10 hard-code 60s/120s/180s
host-side as the Phase 4H contract).

The verifier produces a ``MiningProofVerification`` envelope with per-
check pass/fail/timeout and an overall ``proven`` / ``partial`` /
``failed`` / ``unverifiable`` status. The CLI ``dcent verify-mining``
subcommand exposes it.

This module is **transport-agnostic**: it parses already-collected
JSON. SSH fetching of ``/tmp/s99verify.json`` is the caller's job (the
CLI module wraps the existing ``transport.ssh`` helpers).
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional


# --- contract values --------------------------------------------------------

# Phase 4H budgets (host-side; matches the S99verify on-miner script
# DEFAULT_HANDSHAKE_BUDGET_S / DEFAULT_NONCE_BUDGET_S / DEFAULT_SHARE_BUDGET_S).
DEFAULT_CHAIN_ENUM_BUDGET_S: int = 60
DEFAULT_FIRST_NONCE_BUDGET_S: int = 120
DEFAULT_FIRST_SHARE_BUDGET_S: int = 180

# Per-family default chain-yield floor when the package metadata does
# not declare one. Matches the canonical floors from the Phase 4F
# implementation plan (Phase 6 readiness matrix):
#
#   am2 (Zynq am2 XIL S19j Pro)  : 22 chips   (XIL lab unit milestone yield)
#   am3-bb (S19j Pro BB)         : 3 chains   (proven 3/3 on lab unit)
#   am3-aml (S21 / S19j Pro AML) : 80 chips
#   cv1835 (CV1835 S19j Pro)     : 50 chips
#   am1-s9 (S9)                  : 60 chips
#
# When the s99verify state.json exposes ``unique_chip_replies``
# directly we compare against the floor; when it only exposes
# ``chains_active`` (am3-bb), we fall back to a chains-based floor.
DEFAULT_PARTIAL_YIELD_FLOORS: dict[str, int] = {
    "am1": 60,
    "am1-s9": 60,
    "am2": 22,
    "am2-s19jpro-zynq": 22,
    "am3-bb": 3,  # chains, not chips
    "am3-bb-s19jpro": 3,
    "am3-aml": 80,
    "amlogic": 80,
    "cv1835": 50,
    "bcb100": 1,
}


class MiningProofStatus(str, Enum):
    """Top-level classification produced by the verifier.

    PROVEN
        All Phase 4H checks passed (chain enum, first nonce, first share)
        AND S99verify ``all_passed`` is true (the V1..V14 cold-boot proof
        matrix is green end-to-end).

    PARTIAL
        Phase 4H checks (V7/V9/V10 equivalents) all passed but one or
        more of the broader V1..V14 checks failed. Operator gets a clean
        mining-proof story but the install is not fully cold-boot-clean.

    FAILED
        At least one Phase 4H check failed (chain enum below floor,
        first nonce timeout, or first share timeout).

    UNVERIFIABLE
        The state.json or s99verify.json artifact is missing, malformed,
        truncated, or the verifier could not fetch it. No verdict can be
        rendered. Distinct from FAILED — operator must investigate the
        artifact, not the hardware.
    """

    PROVEN = "proven"
    PARTIAL = "partial"
    FAILED = "failed"
    UNVERIFIABLE = "unverifiable"


class CheckOutcome(str, Enum):
    """Per-check outcome with a TIMEOUT distinction for late-but-eventual
    proofs vs total absence."""

    PASS = "pass"
    FAIL = "fail"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"
    UNVERIFIABLE = "unverifiable"


@dataclass
class MiningProofCheck:
    """Single check in the mining-proof verifier."""

    name: str
    """Short identifier (chain_enum, first_nonce, first_share)."""

    outcome: CheckOutcome
    detail: str = ""
    budget_seconds: Optional[int] = None
    """The time budget the check was held against (None for non-temporal
    checks)."""

    observed_seconds: Optional[float] = None
    """The observed delta-from-service-start (None if unobserved)."""


@dataclass
class MiningProofVerification:
    """Full envelope from the Phase 4H verifier."""

    status: MiningProofStatus
    checks: list[MiningProofCheck] = field(default_factory=list)
    board_family: str = ""
    board_target: str = ""
    platform: str = ""
    state_json_path: str = ""
    s99verify_json_path: str = ""
    all_v14_passed: Optional[bool] = None
    """Echo of S99verify ``all_passed`` when the JSON was available."""

    v14_failures: list[str] = field(default_factory=list)
    """List of V1..V14 check IDs that failed (when s99verify.json
    available). Empty when ``all_v14_passed`` is True."""

    parse_errors: list[str] = field(default_factory=list)
    """Diagnostic messages from JSON parsing. Non-empty when the verifier
    bailed before completing all checks."""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation. Enum values are
        emitted as their string values."""
        d = dataclasses.asdict(self)
        d["status"] = self.status.value
        d["status_explanation"] = status_explanation(self)
        d["next_action"] = next_action(self)
        d["checks"] = [
            {
                "name": c.name,
                "outcome": c.outcome.value,
                "detail": c.detail,
                "budget_seconds": c.budget_seconds,
                "observed_seconds": c.observed_seconds,
            }
            for c in self.checks
        ]
        return d


# --- helpers ---------------------------------------------------------------


def _looks_like_s19k(*parts: str) -> bool:
    blob = " ".join(str(p or "") for p in parts).lower()
    return "s19k" in blob.replace("-", "").replace("_", "").replace(" ", "")


def _resolve_yield_floor(
    board_family: str,
    board_target: str,
    platform: str,
    override: Optional[int],
) -> Optional[int]:
    s19k = _looks_like_s19k(board_family, board_target, platform)
    if override is not None and override > 0:
        if s19k and override == DEFAULT_PARTIAL_YIELD_FLOORS.get("amlogic"):
            return None
        return override
    for key in (board_target, board_family, platform):
        if not key or key not in DEFAULT_PARTIAL_YIELD_FLOORS:
            continue
        if s19k and key in {"amlogic", "am3-aml"}:
            continue
        return DEFAULT_PARTIAL_YIELD_FLOORS[key]
    if s19k:
        return None
    if not (board_target or board_family or platform):
        return None
    return DEFAULT_PARTIAL_YIELD_FLOORS["am2"]  # conservative default


def _safe_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def _read_state_key(state: dict[str, Any], key: str) -> Any:
    """Top-level state.json reader. Returns None when the key is
    missing or the value is empty string."""
    if not isinstance(state, dict):
        return None
    raw = state.get(key)
    if raw == "":
        return None
    return raw


def _temporal_check(
    name: str,
    state: dict[str, Any],
    end_key: str,
    start_key: str,
    budget_s: int,
) -> MiningProofCheck:
    """Generic delta-from-service-start check."""
    end = _safe_int(_read_state_key(state, end_key))
    start = _safe_int(_read_state_key(state, start_key))
    if start is None:
        return MiningProofCheck(
            name=name,
            outcome=CheckOutcome.UNVERIFIABLE,
            detail=f"state.json missing {start_key}",
            budget_seconds=budget_s,
        )
    if end is None:
        return MiningProofCheck(
            name=name,
            outcome=CheckOutcome.TIMEOUT,
            detail=f"state.json missing {end_key} -- check timed out",
            budget_seconds=budget_s,
        )
    delta = float(end - start)
    if delta < 0:
        return MiningProofCheck(
            name=name,
            outcome=CheckOutcome.FAIL,
            detail=f"negative delta ({delta:.1f}s) — clock skew or malformed timestamps",
            budget_seconds=budget_s,
            observed_seconds=delta,
        )
    if delta <= budget_s:
        return MiningProofCheck(
            name=name,
            outcome=CheckOutcome.PASS,
            detail=f"observed +{delta:.1f}s (budget {budget_s}s)",
            budget_seconds=budget_s,
            observed_seconds=delta,
        )
    return MiningProofCheck(
        name=name,
        outcome=CheckOutcome.FAIL,
        detail=f"observed +{delta:.1f}s exceeds budget {budget_s}s",
        budget_seconds=budget_s,
        observed_seconds=delta,
    )


# --- parsing ---------------------------------------------------------------


def parse_state_json(text: str) -> tuple[Optional[dict[str, Any]], list[str]]:
    """Parse a state.json blob. Returns (parsed_dict_or_None, errors)."""
    errors: list[str] = []
    if not text or not text.strip():
        errors.append("state.json is empty")
        return None, errors
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        errors.append(f"state.json malformed: {exc}")
        return None, errors
    if not isinstance(data, dict):
        errors.append(f"state.json is not a JSON object (got {type(data).__name__})")
        return None, errors
    return data, errors


def parse_s99verify_json(
    text: str,
) -> tuple[Optional[dict[str, Any]], list[str]]:
    """Parse a s99verify.json blob (schema v2). Returns
    (parsed_dict_or_None, errors)."""
    errors: list[str] = []
    if not text or not text.strip():
        errors.append("s99verify.json is empty")
        return None, errors
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        errors.append(f"s99verify.json malformed: {exc}")
        return None, errors
    if not isinstance(data, dict):
        errors.append(
            f"s99verify.json is not a JSON object (got {type(data).__name__})"
        )
        return None, errors
    version = data.get("version")
    if version not in (1, 2):
        errors.append(
            f"s99verify.json version={version!r} unsupported (expected 1 or 2)"
        )
    return data, errors


def _v14_failures(s99verify: dict[str, Any]) -> list[str]:
    """List V-check IDs whose ``passed`` field is False."""
    failures: list[str] = []
    checks = s99verify.get("checks")
    if not isinstance(checks, list):
        return failures
    for item in checks:
        if not isinstance(item, dict):
            continue
        if item.get("passed") is False:
            cid = item.get("id")
            if isinstance(cid, str):
                failures.append(cid)
    return failures


def _v14_indeterminate(s99verify: dict[str, Any]) -> list[str]:
    """List V-check IDs whose ``passed`` field is not a strict bool.

    CE-023: a per-check status that is missing, null, a string, or any
    non-boolean value is UNKNOWN safety evidence and must never be treated
    as a pass. These IDs block a PROVEN certification exactly like an
    explicit failure would.
    """
    indeterminate: list[str] = []
    checks = s99verify.get("checks")
    if not isinstance(checks, list):
        return indeterminate
    for item in checks:
        if not isinstance(item, dict):
            continue
        if not isinstance(item.get("passed"), bool):  # None/missing/str/int all flagged
            cid = item.get("id")
            indeterminate.append(cid if isinstance(cid, str) else "<no-id>")
    return indeterminate


# --- public API ------------------------------------------------------------


def verify_mining_proof(
    state_json_text: Optional[str],
    s99verify_json_text: Optional[str] = None,
    *,
    state_json_path: str = "",
    s99verify_json_path: str = "",
    chain_enum_budget_s: int = DEFAULT_CHAIN_ENUM_BUDGET_S,
    first_nonce_budget_s: int = DEFAULT_FIRST_NONCE_BUDGET_S,
    first_share_budget_s: int = DEFAULT_FIRST_SHARE_BUDGET_S,
    partial_yield_floor: Optional[int] = None,
) -> MiningProofVerification:
    """Verify a mining-proof artifact pair.

    Args:
        state_json_text: contents of /var/lib/dcentrald/state.json (or
            an equivalent synthesized fixture). May be None when only
            a s99verify.json is available, but the Phase 4H checks
            cannot run without it.
        s99verify_json_text: contents of /tmp/s99verify.json. Optional;
            when present the V1..V14 ``all_passed`` and per-check
            failures are surfaced.

    Returns:
        A MiningProofVerification envelope. ``status`` is derived from
        the per-check outcomes:

        * PROVEN     — all Phase 4H checks PASS AND all_v14_passed True
        * PARTIAL    — all Phase 4H checks PASS but all_v14_passed False
                       (V11/V12/V13/V14 unverified)
        * FAILED     — at least one Phase 4H check FAIL or TIMEOUT
        * UNVERIFIABLE — state.json missing/malformed
    """

    out = MiningProofVerification(
        status=MiningProofStatus.UNVERIFIABLE,
        state_json_path=state_json_path,
        s99verify_json_path=s99verify_json_path,
    )

    # --- s99verify.json parse (optional but informative) ----------------
    if s99verify_json_text is not None:
        s99data, s99errs = parse_s99verify_json(s99verify_json_text)
        out.parse_errors.extend(s99errs)
        if s99data is not None:
            board_family = s99data.get("board_family")
            board_target = s99data.get("board_target")
            platform = s99data.get("platform")
            if isinstance(board_family, str):
                out.board_family = board_family
            if isinstance(board_target, str):
                out.board_target = board_target
            if isinstance(platform, str):
                out.platform = platform
            all_passed = s99data.get("all_passed")
            out.v14_failures = _v14_failures(s99data)
            indeterminate = _v14_indeterminate(s99data)
            if isinstance(all_passed, bool) and not s99errs:
                if all_passed is True and out.v14_failures:
                    out.parse_errors.append(
                        "s99verify.json inconsistent: all_passed=true but "
                        f"failed checks are present: {', '.join(out.v14_failures)}"
                    )
                    out.all_v14_passed = False
                elif all_passed is True and indeterminate:
                    # CE-023: unknown/skipped safety evidence is never a pass.
                    out.parse_errors.append(
                        "s99verify.json has unknown/indeterminate check "
                        f"status (not a pass): {', '.join(indeterminate)}"
                    )
                    out.all_v14_passed = False
                else:
                    out.all_v14_passed = all_passed

    # --- state.json parse (required) -----------------------------------
    if state_json_text is None:
        out.parse_errors.append("state.json not supplied")
        out.status = MiningProofStatus.UNVERIFIABLE
        return out

    state, state_errs = parse_state_json(state_json_text)
    out.parse_errors.extend(state_errs)
    if state is None:
        out.status = MiningProofStatus.UNVERIFIABLE
        return out

    # state.json may re-emit board_family/board_target/platform; prefer
    # the s99verify-supplied ones but fall back to state.json.
    if not out.board_family:
        bf = state.get("board_family")
        if isinstance(bf, str):
            out.board_family = bf
    if not out.board_target:
        bt = state.get("board_target")
        if isinstance(bt, str):
            out.board_target = bt
    if not out.platform:
        pf = state.get("platform")
        if isinstance(pf, str):
            out.platform = pf

    # --- chain-enum check ----------------------------------------------
    # Prefer unique_chip_replies (am2 / am3-aml / cv1835), fall back to
    # chains_active (am3-bb where the proof surface is per-chain).
    yield_floor = _resolve_yield_floor(
        out.board_family,
        out.board_target,
        out.platform,
        partial_yield_floor,
    )
    chips = _safe_int(_read_state_key(state, "unique_chip_replies"))
    if chips is None:
        chips = _safe_int(_read_state_key(state, "chips_active"))
    chains = _safe_int(_read_state_key(state, "chains_active"))

    # First — was chain enum even reported?
    handshake_start = _safe_int(_read_state_key(state, "dcentrald_started_unix"))
    handshake_end = _safe_int(
        _read_state_key(state, "stratum_handshake_complete_unix")
    )

    if chips is None and chains is None:
        chain_check = MiningProofCheck(
            name="chain_enum",
            outcome=CheckOutcome.UNVERIFIABLE,
            detail="state.json has neither unique_chip_replies nor chains_active",
            budget_seconds=chain_enum_budget_s,
        )
    else:
        # Choose comparator: chips if available, else chains.
        if chips is not None and (out.platform != "am3-bb" or chips >= 50):
            comparator_value = chips
            comparator_name = "unique_chip_replies"
        elif chains is not None:
            comparator_value = chains
            comparator_name = "chains_active"
        else:
            comparator_value = chips or 0
            comparator_name = "unique_chip_replies"

        if yield_floor is None:
            chain_check = MiningProofCheck(
                name="chain_enum",
                outcome=CheckOutcome.UNVERIFIABLE,
                detail=(
                    "No S19k yield floor is pinned; the S21/Amlogic 80-chip "
                    "floor is refused."
                ),
                budget_seconds=chain_enum_budget_s,
            )
        elif comparator_value < yield_floor:
            chain_check = MiningProofCheck(
                name="chain_enum",
                outcome=CheckOutcome.FAIL,
                detail=(
                    f"{comparator_name}={comparator_value} < floor={yield_floor} "
                    f"(platform={out.platform or 'unknown'})"
                ),
                budget_seconds=chain_enum_budget_s,
            )
        else:
            # Also check the handshake time budget — chain enum must
            # complete within 60s of dcentrald start. The Stratum
            # handshake-complete time is the proxy: if we got that
            # within 60s, every previous phase (PSU/PIC/chain init)
            # had to be done first.
            if handshake_start is None or handshake_end is None:
                missing = [
                    key
                    for key, value in (
                        ("dcentrald_started_unix", handshake_start),
                        ("stratum_handshake_complete_unix", handshake_end),
                    )
                    if value is None
                ]
                chain_check = MiningProofCheck(
                    name="chain_enum",
                    outcome=CheckOutcome.UNVERIFIABLE,
                    detail=(
                        f"{comparator_name}={comparator_value} >= floor={yield_floor} "
                        "but chain-enum timing is unverifiable; missing "
                        + ", ".join(missing)
                    ),
                    budget_seconds=chain_enum_budget_s,
                )
            else:
                delta = float(handshake_end - handshake_start)
                if delta < 0:
                    chain_check = MiningProofCheck(
                        name="chain_enum",
                        outcome=CheckOutcome.FAIL,
                        detail=(
                            f"negative handshake delta ({delta:.1f}s) — "
                            "clock skew or malformed timestamps"
                        ),
                        budget_seconds=chain_enum_budget_s,
                        observed_seconds=delta,
                    )
                elif delta <= chain_enum_budget_s:
                    chain_check = MiningProofCheck(
                        name="chain_enum",
                        outcome=CheckOutcome.PASS,
                        detail=(
                            f"{comparator_name}={comparator_value} >= floor={yield_floor}, "
                            f"handshake +{delta:.1f}s (budget {chain_enum_budget_s}s)"
                        ),
                        budget_seconds=chain_enum_budget_s,
                        observed_seconds=delta,
                    )
                else:
                    chain_check = MiningProofCheck(
                        name="chain_enum",
                        outcome=CheckOutcome.FAIL,
                        detail=(
                            f"{comparator_name}={comparator_value} >= floor={yield_floor}, "
                            f"but handshake +{delta:.1f}s exceeds {chain_enum_budget_s}s budget"
                        ),
                        budget_seconds=chain_enum_budget_s,
                        observed_seconds=delta,
                    )

    out.checks.append(chain_check)

    # --- first-nonce check ---------------------------------------------
    out.checks.append(
        _temporal_check(
            name="first_nonce",
            state=state,
            end_key="first_nonce_unix",
            start_key="dcentrald_started_unix",
            budget_s=first_nonce_budget_s,
        )
    )

    # --- first-accepted-share check ------------------------------------
    out.checks.append(
        _temporal_check(
            name="first_share",
            state=state,
            end_key="first_accepted_share_unix",
            start_key="dcentrald_started_unix",
            budget_s=first_share_budget_s,
        )
    )

    # --- classify -------------------------------------------------------
    any_unverifiable = any(
        c.outcome == CheckOutcome.UNVERIFIABLE for c in out.checks
    )
    any_failed = any(
        c.outcome in (CheckOutcome.FAIL, CheckOutcome.TIMEOUT) for c in out.checks
    )
    all_passed = all(c.outcome == CheckOutcome.PASS for c in out.checks)

    if any_unverifiable and not any_failed:
        out.status = MiningProofStatus.UNVERIFIABLE
    elif any_failed:
        out.status = MiningProofStatus.FAILED
    elif all_passed:
        if out.all_v14_passed is True:
            out.status = MiningProofStatus.PROVEN
        elif out.all_v14_passed is False:
            out.status = MiningProofStatus.PARTIAL
        else:
            # No s99verify.json supplied. The Phase 4H checks are green
            # but we cannot certify V11/V12/V13/V14 — call it PARTIAL.
            out.status = MiningProofStatus.PARTIAL
    else:
        # Should be unreachable given the boolean fan-out above, but
        # keep the verdict conservative.
        out.status = MiningProofStatus.UNVERIFIABLE

    # Always admit. Blank identity used to skip this gate and inherit the
    # AM2 yield floor, so green timestamps could be certified PROVEN.
    from dcent_toolbox.core.device_capabilities import observations_from_mapping
    from dcent_toolbox.core.verify_admission import (
        VERIFY_STATUS_BLOCKED,
        plan_verify_admission,
    )

    model = ""
    if isinstance(state, dict):
        for key in ("model", "miner_model", "sku"):
            raw = state.get(key)
            if isinstance(raw, str) and raw.strip():
                model = raw.strip()
                break
    admit = plan_verify_admission(
        observations_from_mapping(
            {
                "board_target": out.board_target,
                "board_family": out.board_family,
                "model": model,
                "platform": out.platform,
            }
        )
    )
    if admit.status == VERIFY_STATUS_BLOCKED or not admit.mining_proof_allowed:
        out.status = MiningProofStatus.UNVERIFIABLE
        out.parse_errors.append(admit.reason)

    return out


# --- collection helpers ----------------------------------------------------


def has_failures(verification: MiningProofVerification) -> bool:
    """Return True iff the verification status is FAILED."""
    return verification.status == MiningProofStatus.FAILED


def status_explanation(verification: MiningProofVerification) -> str:
    """Conservative one-line meaning of the top-level proof status."""
    if verification.status == MiningProofStatus.PROVEN:
        return (
            "PROVEN: chain enum, first nonce, and first accepted share met "
            "their time budgets, and S99verify V1..V14 reported all_passed=true."
        )
    if verification.status == MiningProofStatus.PARTIAL:
        if verification.all_v14_passed is False:
            failures = (
                ", ".join(verification.v14_failures)
                if verification.v14_failures
                else "one or more V1..V14 checks"
            )
            return (
                "PARTIAL: Phase 4H mining checks passed, but S99verify is "
                f"not fully green ({failures}); this is not PROVEN."
            )
        return (
            "PARTIAL: Phase 4H mining checks passed, but S99verify V1..V14 "
            "was absent or not fully trusted; this is not PROVEN."
        )
    if verification.status == MiningProofStatus.FAILED:
        failed = [
            c.name
            for c in verification.checks
            if c.outcome in (CheckOutcome.FAIL, CheckOutcome.TIMEOUT)
        ]
        suffix = f": {', '.join(failed)}" if failed else ""
        return (
            "FAILED: at least one Phase 4H mining check failed or timed out"
            f"{suffix}."
        )
    if verification.parse_errors:
        return (
            "UNVERIFIABLE: required proof artifacts or timestamps could not "
            "be trusted; no hardware verdict was rendered."
        )
    return (
        "UNVERIFIABLE: required proof evidence did not satisfy the proof "
        "contract; no hardware verdict was rendered."
    )


def next_action(verification: MiningProofVerification) -> str:
    """Conservative operator guidance for the current proof status."""
    if verification.status == MiningProofStatus.PROVEN:
        return (
            "Record the proof artifact; no stronger mining-proof action is required."
        )
    if verification.status == MiningProofStatus.PARTIAL:
        return (
            "Inspect S99verify V1..V14, fix the missing or failed checks, "
            "then rerun verify-mining before calling the install PROVEN."
        )
    if verification.status == MiningProofStatus.FAILED:
        return (
            "Treat mining proof as failed; inspect the failed/time-out checks "
            "and do not promote the install without a new passing run."
        )
    return (
        "Collect readable /var/lib/dcentrald/state.json and /tmp/s99verify.json "
        "from the target, then rerun verify-mining."
    )


def status_emoji(status: MiningProofStatus) -> str:
    """Human glyph for CLI output. Plain ASCII only — the toolbox
    runs on Windows shells without UTF-8 by default."""
    return {
        MiningProofStatus.PROVEN: "[OK]",
        MiningProofStatus.PARTIAL: "[PARTIAL]",
        MiningProofStatus.FAILED: "[FAIL]",
        MiningProofStatus.UNVERIFIABLE: "[UNVERIFIABLE]",
    }[status]
