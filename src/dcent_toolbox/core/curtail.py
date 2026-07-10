# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Curtailment orchestration — curtail / sleep / wake across vendors.

This is the CLI-independent core for ``dcent curtail|sleep|wake``. It owns:

* the structured per-target outcome vocabulary (:class:`CurtailOutcome`),
* per-firmware dispatch onto the EXISTING backend power ops (it never edits
  backends and never invents a write path), and
* the small local **wake state store** under ``~/.dcent/curtail-state.json``
  so ``wake`` can restore the operating state recorded at curtail/sleep time.

Power semantics
---------------
* **curtail** — drop the unit to lowest power / cut hash *fast* (grid /
  demand-response). The strongest cut-hash a vendor supports.
* **sleep** — low-power idle (a softer curtail; stop hashing or lowest
  power mode, intended to be held and later woken).
* **wake** — restore the operating state captured when the unit was last
  curtailed/slept. With no recorded state we fall back to the vendor's
  "resume / normal power" op.

Honesty contract
----------------
Every op returns a :class:`CurtailOutcome` whose ``status`` is one of
:data:`CURTAIL_STATUSES`. A vendor that lacks a cut-hash/low-power op returns
``unsupported`` — we never fake success. Backend ACK is **command
acknowledged**, NOT verified low-power state: ``verification_state`` stays
``not_attempted`` because we do not read the live power draw back. This
mirrors the ``fan set`` truth-contract.

Vendor dispatch (uses existing ops only)
-----------------------------------------
* **WhatsMiner** — full native: ``power_off_op`` (curtail), ``set_power_mode_op``
  low/normal (sleep/soft-curtail + wake), ``power_on_op`` (wake).
* **Avalon/Canaan** — ``set_workmode_op`` (low workmode = curtail/sleep,
  restore = wake). No on/off; workmode is the lever.
* **BraiinsOS / LuxOS / stock-Bitmain / VNish** — synthesize via the shared
  CGMiner transport: ``disable_pool`` + ``restart`` (curtail/sleep: stop
  feeding work), ``enable_pool`` + ``restart`` (wake). LuxOS additionally
  has native ``curtail``/``sleep``/``wakeup`` luxminer verbs which we prefer.
* **DCENT_OS** — ``unsupported`` (PerformanceMode is the Rust dcentrald side,
  out of scope for the toolbox per the W11 brief).
* **BitAxe / unknown** — ``unsupported``.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dcent_toolbox.backends import get_backend
from dcent_toolbox.core.miner import FirmwareType, Miner


# ---------------------------------------------------------------------------
# Verbs
# ---------------------------------------------------------------------------
VERB_CURTAIL = "curtail"
VERB_SLEEP = "sleep"
VERB_WAKE = "wake"
CURTAIL_VERBS = (VERB_CURTAIL, VERB_SLEEP, VERB_WAKE)

# curtail/sleep are power-cutting (state-changing). wake is restoring but
# still state-changing. All three require --yes to execute.
WRITE_VERBS = (VERB_CURTAIL, VERB_SLEEP, VERB_WAKE)


# ---------------------------------------------------------------------------
# Structured per-op outcome vocabulary (mirrors backend OpOutcome / CgStatus)
# ---------------------------------------------------------------------------
CURTAIL_SUCCESS = "success"
CURTAIL_AUTH_DENIED = "auth-denied"
CURTAIL_UNREACHABLE = "unreachable"
CURTAIL_UNSUPPORTED = "unsupported"
CURTAIL_FAILED = "failed"
# Pre-contact, fail-closed states (no device contact happened).
CURTAIL_DRY_RUN = "dry_run_ready"
CURTAIL_CONFIRMATION_REQUIRED = "confirmation_required"

CURTAIL_STATUSES = (
    CURTAIL_SUCCESS,
    CURTAIL_AUTH_DENIED,
    CURTAIL_UNREACHABLE,
    CURTAIL_UNSUPPORTED,
    CURTAIL_FAILED,
    CURTAIL_DRY_RUN,
    CURTAIL_CONFIRMATION_REQUIRED,
)

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"

# Canonical RALPH 9H proof-ladder rung per status (kept separate from the
# fine-grained FSM status, exactly like fan.py). Backend ACK only ever
# reaches `execution_attempted_only` — we never read back live power.
_CANONICAL_LADDER_BY_STATUS = {
    CURTAIL_DRY_RUN: "dry_run_ready",
    CURTAIL_CONFIRMATION_REQUIRED: "confirmation_required",
    CURTAIL_SUCCESS: "execution_attempted_only",
    CURTAIL_AUTH_DENIED: "execution_attempted_only",
    CURTAIL_FAILED: "execution_attempted_only",
    CURTAIL_UNREACHABLE: "local_artifact_only",
    CURTAIL_UNSUPPORTED: "local_artifact_only",
}


def canonical_ladder_for(status: str) -> str:
    """Map a curtail status to the canonical RALPH 9H proof-ladder rung."""
    return _CANONICAL_LADDER_BY_STATUS.get(status, "local_artifact_only")


@dataclass
class CurtailOutcome:
    """Structured result of one curtail/sleep/wake op against one target.

    Never a bare bool. ``status`` is one of :data:`CURTAIL_STATUSES`;
    ``ok`` is True only for :data:`CURTAIL_SUCCESS`. ``device_contact``
    distinguishes a refused write from an unreachable miner.
    """

    ip: str
    verb: str
    status: str
    firmware: str = "unknown"
    op: str = ""
    message: str = ""
    device_contact: bool = False
    # For wake: what operating state we restored (or attempted to).
    restored_from: str = ""
    verification_state: str = VERIFICATION_STATE_NOT_ATTEMPTED

    @property
    def ok(self) -> bool:
        return self.status == CURTAIL_SUCCESS

    @property
    def proof_ladder_state(self) -> str:
        return canonical_ladder_for(self.status)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "verb": self.verb,
            "status": self.status,
            "success": self.ok,
            "firmware": self.firmware,
            "op": self.op,
            "message": self.message,
            "device_contact": self.device_contact,
            "restored_from": self.restored_from,
            "verification_state": self.verification_state,
            "proof_ladder_state": self.proof_ladder_state,
        }


# ---------------------------------------------------------------------------
# Wake state store (~/.dcent/curtail-state.json)
# ---------------------------------------------------------------------------
def _dcent_home() -> Path:
    """Return the ``~/.dcent`` directory, honoring ``DCENT_HOME`` (testable)."""
    home = os.environ.get("DCENT_HOME") or os.path.expanduser("~")
    return Path(home) / ".dcent"


def state_file_path() -> Path:
    """Canonical path of the curtail wake-state store."""
    return _dcent_home() / "curtail-state.json"


def _load_state() -> dict[str, Any]:
    path = state_file_path()
    try:
        raw = path.read_text(encoding="utf-8")
    except (FileNotFoundError, OSError):
        return {}
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    if not isinstance(data, dict):
        return {}
    targets = data.get("targets")
    if not isinstance(targets, dict):
        data["targets"] = {}
    return data


def _atomic_write_state(data: dict[str, Any]) -> None:
    path = state_file_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def record_pre_curtail_state(
    ip: str,
    *,
    verb: str,
    firmware: str,
    prior_mode: str,
) -> None:
    """Persist the operating state for *ip* so ``wake`` can restore it.

    ``prior_mode`` is the vendor-specific token describing what the unit was
    doing before we curtailed/slept it (e.g. ``"normal"`` for WhatsMiner, the
    previous workmode int as a string for Avalon, or ``"hashing"`` for the
    cgminer-pool-disable path). Stored per-IP; the newest curtail/sleep wins.
    """
    data = _load_state()
    targets = data.setdefault("targets", {})
    targets[ip] = {
        "verb": verb,
        "firmware": firmware,
        "prior_mode": prior_mode,
        "ts": int(time.time()),
    }
    _atomic_write_state(data)


def get_pre_curtail_state(ip: str) -> dict[str, Any] | None:
    """Return the recorded pre-curtail state for *ip*, or ``None``."""
    data = _load_state()
    entry = data.get("targets", {}).get(ip)
    return entry if isinstance(entry, dict) else None


def clear_pre_curtail_state(ip: str) -> None:
    """Drop the recorded state for *ip* (called after a successful wake)."""
    data = _load_state()
    targets = data.get("targets", {})
    if ip in targets:
        del targets[ip]
        _atomic_write_state(data)


# ---------------------------------------------------------------------------
# Backend op result normalization
# ---------------------------------------------------------------------------
def _normalize_op_status(raw_status: str) -> str:
    """Map a backend OpOutcome / CgStatus string to a curtail status."""
    s = (raw_status or "").strip().lower()
    if s in ("success",):
        return CURTAIL_SUCCESS
    if s in ("auth-denied", "permission-denied", "api-not-allowed"):
        return CURTAIL_AUTH_DENIED
    if s in ("unreachable", "transport-error"):
        return CURTAIL_UNREACHABLE
    if s in ("unsupported",):
        return CURTAIL_UNSUPPORTED
    # api-error / bad-response / anything else: the miner answered but the
    # op failed on the device side.
    return CURTAIL_FAILED


def _outcome_from_backend_op(
    ip: str,
    *,
    verb: str,
    firmware: str,
    op_name: str,
    op_result: Any,
    restored_from: str = "",
) -> CurtailOutcome:
    """Build a :class:`CurtailOutcome` from a backend OpOutcome-like result.

    Accepts the WhatsMiner / Avalon ``OpOutcome`` (``.status`` / ``.message``
    / ``.device_contact``) or a CGMiner ``CgResult`` (``.status`` is a
    ``CgStatus`` enum with a ``.value``).
    """
    status_attr = getattr(op_result, "status", None)
    # CgStatus is a str-enum; OpOutcome.status is already a str.
    raw_status = getattr(status_attr, "value", status_attr)
    message = getattr(op_result, "message", "") or ""
    device_contact = bool(getattr(op_result, "device_contact", False))
    # CgResult has no device_contact; infer from status (success/api-error =
    # reachable; transport-error = not).
    if not hasattr(op_result, "device_contact"):
        device_contact = _normalize_op_status(str(raw_status)) not in (
            CURTAIL_UNREACHABLE,
        )
    return CurtailOutcome(
        ip=ip,
        verb=verb,
        status=_normalize_op_status(str(raw_status)),
        firmware=firmware,
        op=op_name,
        message=message,
        device_contact=device_contact,
        restored_from=restored_from,
    )


def _unsupported(
    ip: str, *, verb: str, firmware: str, message: str
) -> CurtailOutcome:
    return CurtailOutcome(
        ip=ip,
        verb=verb,
        status=CURTAIL_UNSUPPORTED,
        firmware=firmware,
        op="",
        message=message,
        device_contact=False,
    )


# ---------------------------------------------------------------------------
# Per-firmware dispatch
# ---------------------------------------------------------------------------
async def _curtail_whatsminer(backend, miner, verb, fw) -> CurtailOutcome:
    # curtail = strongest cut (power_off). sleep = low-power mode (held).
    if verb == VERB_CURTAIL:
        record_pre_curtail_state(miner.ip, verb=verb, firmware=fw, prior_mode="power_on")
        res = await backend.power_off_op(miner)
        return _outcome_from_backend_op(
            miner.ip, verb=verb, firmware=fw, op_name="power_off", op_result=res,
        )
    if verb == VERB_SLEEP:
        record_pre_curtail_state(miner.ip, verb=verb, firmware=fw, prior_mode="normal")
        res = await backend.set_power_mode_op(miner, "low")
        return _outcome_from_backend_op(
            miner.ip, verb=verb, firmware=fw, op_name="set_power_mode(low)",
            op_result=res,
        )
    # wake
    prior = get_pre_curtail_state(miner.ip)
    if prior and prior.get("verb") == VERB_SLEEP:
        # Slept via low-power mode → restore normal power.
        res = await backend.set_power_mode_op(miner, "normal")
        op_name, restored = "set_power_mode(normal)", prior.get("prior_mode", "normal")
    else:
        # Curtailed via power_off (or no record) → power_on.
        res = await backend.power_on_op(miner)
        op_name = "power_on"
        restored = prior.get("prior_mode", "power_on") if prior else "power_on"
    outcome = _outcome_from_backend_op(
        miner.ip, verb=verb, firmware=fw, op_name=op_name, op_result=res,
        restored_from=restored,
    )
    if outcome.ok:
        clear_pre_curtail_state(miner.ip)
    return outcome


async def _curtail_avalon(backend, miner, verb, fw) -> CurtailOutcome:
    # Avalon: workmode is the only power lever (no on/off). Low workmode (0)
    # = curtail/sleep; restore the recorded workmode (default 1) = wake.
    LOW_WORKMODE = 0
    DEFAULT_WORKMODE = 1
    if verb in (VERB_CURTAIL, VERB_SLEEP):
        prior_wm = await _read_avalon_workmode(backend, miner)
        record_pre_curtail_state(
            miner.ip, verb=verb, firmware=fw,
            prior_mode=str(prior_wm if prior_wm is not None else DEFAULT_WORKMODE),
        )
        res = await backend.set_workmode_op(miner, LOW_WORKMODE)
        return _outcome_from_backend_op(
            miner.ip, verb=verb, firmware=fw,
            op_name=f"set_workmode({LOW_WORKMODE})", op_result=res,
        )
    # wake — restore recorded workmode, else a sensible default.
    prior = get_pre_curtail_state(miner.ip)
    try:
        restore_wm = int(prior["prior_mode"]) if prior else DEFAULT_WORKMODE
    except (KeyError, TypeError, ValueError):
        restore_wm = DEFAULT_WORKMODE
    res = await backend.set_workmode_op(miner, restore_wm)
    outcome = _outcome_from_backend_op(
        miner.ip, verb=verb, firmware=fw,
        op_name=f"set_workmode({restore_wm})", op_result=res,
        restored_from=str(restore_wm),
    )
    if outcome.ok:
        clear_pre_curtail_state(miner.ip)
    return outcome


async def _read_avalon_workmode(backend, miner) -> int | None:
    """Best-effort current workmode read (None if unreadable)."""
    try:
        val = await backend.get_config(miner, "workmode")
    except Exception:
        return None
    try:
        return int(val) if val is not None else None
    except (TypeError, ValueError):
        return None


async def _curtail_via_cgminer(miner, verb, fw) -> CurtailOutcome:
    """Synthesize curtail/wake for cgminer-speaking fw with no native op.

    curtail/sleep → ``disablepool|0`` + ``restart`` (stop feeding the active
    pool work). wake → ``enablepool|0`` + ``restart``. There is no literal
    cgminer "pause"; this is the established synthesizable curtail.
    """
    from dcent_toolbox.transport import cgminer_api

    if verb in (VERB_CURTAIL, VERB_SLEEP):
        record_pre_curtail_state(miner.ip, verb=verb, firmware=fw, prior_mode="hashing")
        res = await cgminer_api.disable_pool(miner.ip, 0)
        outcome = _outcome_from_backend_op(
            miner.ip, verb=verb, firmware=fw,
            op_name="disablepool|0", op_result=res,
        )
        # If the pool was disabled, kick a restart so the miner stops feeding
        # work to the chains. A restart often drops the socket (transport
        # error) — that does NOT downgrade an already-successful disable.
        if outcome.ok:
            await _best_effort_cgminer_restart(miner.ip)
        return outcome
    # wake
    res = await cgminer_api.enable_pool(miner.ip, 0)
    outcome = _outcome_from_backend_op(
        miner.ip, verb=verb, firmware=fw,
        op_name="enablepool|0", op_result=res, restored_from="hashing",
    )
    if outcome.ok:
        await _best_effort_cgminer_restart(miner.ip)
        clear_pre_curtail_state(miner.ip)
    return outcome


async def _best_effort_cgminer_restart(ip: str) -> None:
    from dcent_toolbox.transport import cgminer_api

    try:
        await cgminer_api.restart(ip)
    except Exception:
        # Restart is best-effort; the disable/enable is the load-bearing op.
        pass


async def _curtail_luxos(backend, miner, verb, fw) -> CurtailOutcome:
    """LuxOS native curtail/sleep/wakeup via the luxminer HTTP API.

    Prefers the native verbs; if the firmware rejects them we fall back to
    the cgminer disablepool/restart synthesis so a LuxOS unit is never left
    silently unsupported.
    """
    verb_map = {VERB_CURTAIL: "curtail", VERB_SLEEP: "sleep", VERB_WAKE: "wakeup"}
    native = verb_map[verb]
    if verb in (VERB_CURTAIL, VERB_SLEEP):
        record_pre_curtail_state(miner.ip, verb=verb, firmware=fw, prior_mode="active")
    try:
        reply = await backend._api_command(miner, native)
    except Exception as exc:  # network/transport error
        return CurtailOutcome(
            ip=miner.ip, verb=verb, status=CURTAIL_UNREACHABLE, firmware=fw,
            op=f"luxminer:{native}", message=str(exc), device_contact=False,
        )
    if reply is None:
        # API rejected/unavailable → synthesize via cgminer so we still act.
        synth = await _curtail_via_cgminer(miner, verb, fw)
        # Patch op/message in-place — CurtailOutcome is not frozen and synth is local.
        synth.op = f"luxminer:{native}→cgminer:{synth.op}"
        synth.message = (
            f"LuxOS native '{native}' returned no reply; "
            f"fell back to cgminer synthesis. {synth.message}".strip()
        )
        return synth
    outcome = CurtailOutcome(
        ip=miner.ip, verb=verb, status=CURTAIL_SUCCESS, firmware=fw,
        op=f"luxminer:{native}",
        message=f"LuxOS native '{native}' acknowledged.",
        device_contact=True,
        restored_from="active" if verb == VERB_WAKE else "",
    )
    if verb == VERB_WAKE:
        clear_pre_curtail_state(miner.ip)
    return outcome


# Firmware families that speak the CGMiner privileged-write API and have no
# native curtail op (synthesize via disablepool/restart). Canaan is NOT here:
# it routes to the Avalon workmode lever above.
_CGMINER_SYNTH_FIRMWARES = frozenset(
    {
        FirmwareType.BRAIINSOS,
        FirmwareType.STOCK_BITMAIN,
        FirmwareType.VNISH,
    }
)


async def execute_curtail(miner: Miner, verb: str) -> CurtailOutcome:
    """Dispatch a single curtail/sleep/wake op for *miner* using its backend.

    Selects the per-vendor path by detected firmware and calls only the
    EXISTING backend ops. Returns a structured :class:`CurtailOutcome`;
    a vendor that lacks a cut-hash/low-power op returns ``unsupported``.
    """
    if verb not in CURTAIL_VERBS:
        raise ValueError(f"unknown curtail verb {verb!r}")

    fw = miner.firmware
    fw_label = fw.value if isinstance(fw, FirmwareType) else str(fw)
    backend = get_backend(miner)

    try:
        if fw == FirmwareType.STOCK_WHATSMINER:
            return await _curtail_whatsminer(backend, miner, verb, fw_label)
        if fw == FirmwareType.STOCK_CANAAN and hasattr(backend, "set_workmode_op"):
            # Avalon/Canaan stock backend with workmode lever.
            return await _curtail_avalon(backend, miner, verb, fw_label)
        if fw == FirmwareType.LUXOS:
            return await _curtail_luxos(backend, miner, verb, fw_label)
        if fw in _CGMINER_SYNTH_FIRMWARES:
            return await _curtail_via_cgminer(miner, verb, fw_label)
        if fw == FirmwareType.DCENTOS:
            return _unsupported(
                miner.ip, verb=verb, firmware=fw_label,
                message=(
                    "DCENT_OS curtail is handled by the Rust dcentrald "
                    "PerformanceMode, not the toolbox (out of scope). No "
                    "miner contact, no power change."
                ),
            )
        if fw == FirmwareType.BITAXE:
            return _unsupported(
                miner.ip, verb=verb, firmware=fw_label,
                message="BitAxe / ESP-Miner has no curtail/sleep/wake op.",
            )
        return _unsupported(
            miner.ip, verb=verb, firmware=fw_label,
            message=(
                f"No curtail path for firmware '{fw_label}'. Run "
                f"`dcent detect {miner.ip}` to identify the unit first."
            ),
        )
    except Exception as exc:  # transport/backend exception → structured fail
        return CurtailOutcome(
            ip=miner.ip, verb=verb, status=CURTAIL_UNREACHABLE,
            firmware=fw_label, op="", message=str(exc), device_contact=False,
        )
