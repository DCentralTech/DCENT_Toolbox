# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent doctor — canonical first-step diagnostic orchestrator.

Every persona (recovery tech / hacker / home miner / fleet op / bench
dev) currently has to glue together 6-10 commands to figure out what
shape a miner is in. ``dcent doctor`` is the single ``asyncio.gather``
orchestrator that runs them all in parallel against one target and
emits a unified report. The report also carries the DCENT_OS donation
posture (``donation_status`` row, C6 2026-09-01): 0% fee by default,
opt-in donation, fund link included — read-only, never a mutation.

Hard guarantees
---------------
* **Doctor NEVER crashes** — every sub-check is wrapped in a
  try/except that turns the exception into a ``CheckResult`` with
  ``status="error"``. Partial reports are always emitted.
* **Read-only** — no command spawned here mutates the miner.
* **Transport-agnostic** — every check that needs SSH gets it via the
  upstream module (preflight / fingerprint / verifier / audit), so we
  inherit their credential cycling + 3-layer SSH fallback.

The CLI wrapper at ``cli/commands/doctor.py`` is a thin argparse +
dispatch shim on top of ``run_doctor``.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

_log = logging.getLogger(__name__)


# --- status / severity ------------------------------------------------------


class CheckStatus(str, Enum):
    """Per-check status. PASS / FAIL semantics differ from BLOCKER /
    WARNING / INFO — preflight checks already use the latter, so we
    surface those as-is via a separate ``severity`` field on the
    result envelope.

    PASS         — the check ran and the observed state is healthy
    FAIL         — the check ran and the observed state is broken
    BLOCKER      — preflight blocker (cannot proceed with install)
    WARNING      — preflight warning (proceed with caution)
    INFO         — informational only
    ERROR        — the check itself raised an exception
    SKIPPED      — the check was intentionally not run (mode=quick, etc.)
    """

    PASS = "pass"
    FAIL = "fail"
    BLOCKER = "blocker"
    WARNING = "warning"
    INFO = "info"
    ERROR = "error"
    SKIPPED = "skipped"


# --- result types -----------------------------------------------------------


@dataclass
class DoctorCheckResult:
    """One sub-check result.

    Attributes
    ----------
    name
        Short identifier (``preflight``, ``fingerprint``, ``verify_mining``…).
    status
        :class:`CheckStatus` value.
    summary
        Human-readable one-liner shown in the table / markdown.
    evidence
        Free-form structured payload — exactly what the upstream
        helper returned, JSON-friendly.
    suggested_next_command
        Concrete ``dcent <subcommand> <args>`` invocation that an
        operator can copy-paste to advance the investigation.
    error
        Exception string when ``status == ERROR``; otherwise None.
    elapsed_s
        How long this sub-check took. Useful for spotting SSH
        hangs / dead targets.
    """

    name: str
    status: CheckStatus
    summary: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    suggested_next_command: Optional[str] = None
    error: Optional[str] = None
    elapsed_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        d = dataclasses.asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class SeverityCounts:
    blocker: int = 0
    warning: int = 0
    info: int = 0
    fail: int = 0
    error: int = 0
    pass_: int = 0  # 'pass' is a keyword
    skipped: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "blocker": self.blocker,
            "warning": self.warning,
            "info": self.info,
            "fail": self.fail,
            "error": self.error,
            "pass": self.pass_,
            "skipped": self.skipped,
        }


@dataclass
class DoctorReport:
    """Full envelope returned by :func:`run_doctor`.

    Always emitted — even when every sub-check errors out the report
    still classifies the target, just with ``status=error`` rows.
    """

    target_ip: str
    timestamp: str = ""
    mode: str = "full"
    board_family: str = "unknown"
    firmware: str = "unknown"
    severity_counts: SeverityCounts = field(default_factory=SeverityCounts)
    checks: list[DoctorCheckResult] = field(default_factory=list)
    suggested_next_commands: list[str] = field(default_factory=list)
    # P0 S19k honesty (empty when not an S19k surface).
    s19k_honesty: dict[str, Any] = field(default_factory=dict)
    customer_writable: Optional[bool] = None
    flash_allowed: Optional[bool] = None
    route_status: str = ""
    mining_claimed: Optional[bool] = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "target_ip": self.target_ip,
            "timestamp": self.timestamp,
            "mode": self.mode,
            "board_family": self.board_family,
            "firmware": self.firmware,
            "severity_counts": self.severity_counts.to_dict(),
            "checks": [c.to_dict() for c in self.checks],
            "suggested_next_commands": list(self.suggested_next_commands),
        }
        if self.s19k_honesty:
            payload["s19k_honesty"] = dict(self.s19k_honesty)
        if self.customer_writable is not None:
            payload["customer_writable"] = self.customer_writable
        if self.flash_allowed is not None:
            payload["flash_allowed"] = self.flash_allowed
        if self.route_status:
            payload["route_status"] = self.route_status
        if self.mining_claimed is not None:
            payload["mining_claimed"] = self.mining_claimed
        return payload


# --- safe wrappers ----------------------------------------------------------


async def _safe_call(
    name: str,
    coro_fn,
    *args,
    skipped_reason: Optional[str] = None,
    **kwargs,
) -> DoctorCheckResult:
    """Wrap an async callable so any exception becomes a
    ``status=ERROR`` :class:`DoctorCheckResult`.

    ``coro_fn`` may be either an async function or a sync function;
    sync functions are run inline (cheap).
    """
    if skipped_reason is not None:
        return DoctorCheckResult(
            name=name,
            status=CheckStatus.SKIPPED,
            summary=skipped_reason,
            elapsed_s=0.0,
        )

    start = time.monotonic()
    try:
        if asyncio.iscoroutinefunction(coro_fn):
            data = await coro_fn(*args, **kwargs)
        else:
            data = coro_fn(*args, **kwargs)
        elapsed = time.monotonic() - start
        return DoctorCheckResult(
            name=name,
            status=CheckStatus.PASS,  # caller may downgrade below
            summary="ok",
            evidence={"raw": data} if data is not None else {},
            elapsed_s=elapsed,
        )
    except Exception as exc:  # noqa: BLE001 — we want to catch everything
        elapsed = time.monotonic() - start
        return DoctorCheckResult(
            name=name,
            status=CheckStatus.ERROR,
            summary=f"{type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
            elapsed_s=elapsed,
        )


# --- individual check wrappers ---------------------------------------------
# Each returns a DoctorCheckResult. Failures are caught here so the
# orchestrator never sees an exception.


async def _check_preflight(
    target: str, password: Optional[str], timeout: float
) -> DoctorCheckResult:
    start = time.monotonic()
    try:
        from dcent_toolbox.core.miner import Miner
        from dcent_toolbox.core.preflight import (
            Severity,
            detect_board_family,
            gather_miner_state,
            run_preflight_checks,
        )

        miner = Miner(ip=target)
        state = await gather_miner_state(miner, password=password, timeout=timeout)
        if state is None:
            return DoctorCheckResult(
                name="preflight",
                status=CheckStatus.ERROR,
                summary=(
                    f"could not read this miner over SSH — most often the "
                    f"password is not one the toolbox knows (stock defaults "
                    f"include root/root and miner/miner), SSH is disabled "
                    f"by the firmware, or {target} is unreachable"
                ),
                error="gather_miner_state returned None",
                elapsed_s=time.monotonic() - start,
                suggested_next_command=f"dcent password {target}",
            )

        # Run the standard preflight checks. rootfs_size=0 -> just
        # report findings; doctor isn't trying to install.
        findings = run_preflight_checks(state, rootfs_size=0)
        board_family = detect_board_family(state)

        n_blocker = sum(1 for f in findings if f.severity == Severity.BLOCKER)
        n_warning = sum(1 for f in findings if f.severity == Severity.WARNING)
        n_info = sum(1 for f in findings if f.severity == Severity.INFO)

        if n_blocker:
            status = CheckStatus.BLOCKER
        elif n_warning:
            status = CheckStatus.WARNING
        else:
            status = CheckStatus.PASS

        evidence = {
            "board_family": board_family,
            "firmware_type": state.firmware_type,
            "firmware_version": state.firmware_version,
            "model": state.model,
            "soc": state.soc,
            "arch": state.arch,
            "kernel_version": state.kernel_version,
            "mac": state.mac,
            "mtd_count": state.mtd_count,
            "has_ubi": state.has_ubi,
            "tmp_free_kb": state.tmp_free_kb,
            "ram_mb": state.ram_mb,
            "dspic_probe": dict(state.dspic_probe),
            "dspic_ack": dict(getattr(state, "dspic_ack", {}) or {}),
            "dspic_framed": dict(getattr(state, "dspic_framed", {}) or {}),
            "findings": [
                {
                    "severity": f.severity.value,
                    "label": f.label,
                    "detail": f.detail,
                }
                for f in findings
            ],
        }

        summary = (
            f"{board_family or 'unknown'} / {state.firmware_type or 'unknown'} — "
            f"{n_blocker} blocker · {n_warning} warning · {n_info} info"
        )
        return DoctorCheckResult(
            name="preflight",
            status=status,
            summary=summary,
            evidence=evidence,
            elapsed_s=time.monotonic() - start,
        )
    except Exception as exc:  # noqa: BLE001
        return DoctorCheckResult(
            name="preflight",
            status=CheckStatus.ERROR,
            summary=f"preflight raised {type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
            elapsed_s=time.monotonic() - start,
        )


async def _check_fingerprint(
    target: str, password: Optional[str]
) -> DoctorCheckResult:
    start = time.monotonic()
    try:
        from dcent_toolbox.core.miner import Miner
        from dcent_toolbox.unlocks.board_fingerprint import (
            BoardType,
            fingerprint_board,
        )

        miner = Miner(ip=target)
        fp = await fingerprint_board(miner, password=password)
        if fp is None or fp.board_type == BoardType.UNKNOWN:
            status = CheckStatus.WARNING
            board_label = fp.board_type.value if fp else "unknown"
            summary = f"board type unidentified (got {board_label})"
        else:
            status = CheckStatus.PASS
            summary = (
                f"{fp.board_variant or fp.board_type.value} "
                f"({fp.soc or '?'}, {len(fp.unlocks)} reference unlocks)"
            )

        evidence = fp.to_dict() if fp else {}
        return DoctorCheckResult(
            name="fingerprint",
            status=status,
            summary=summary,
            evidence=evidence,
            elapsed_s=time.monotonic() - start,
        )
    except Exception as exc:  # noqa: BLE001
        return DoctorCheckResult(
            name="fingerprint",
            status=CheckStatus.ERROR,
            summary=f"fingerprint raised {type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
            elapsed_s=time.monotonic() - start,
        )


async def _check_verify_mining(
    target: str, password: Optional[str], timeout: float
) -> DoctorCheckResult:
    """Pull /tmp/s99verify.json + state.json and run the Phase 4H
    verifier. Never crashes; if the files don't exist we report
    UNVERIFIABLE."""
    start = time.monotonic()
    try:
        from dcent_toolbox.core.credentials import get_credentials
        from dcent_toolbox.core.miner import Miner
        from dcent_toolbox.core.verifier import (
            MiningProofStatus,
            verify_mining_proof,
        )
        from dcent_toolbox.transport.ssh import ssh_command

        miner = Miner(ip=target)
        state_text: Optional[str] = None
        s99_text: Optional[str] = None

        # Best-effort credential cycling. None on every error.
        for user, pwd in get_credentials(miner.firmware, password=password):
            try:
                state_text = await ssh_command(
                    target, user, pwd,
                    "cat /var/lib/dcentrald/state.json 2>/dev/null",
                    timeout=timeout,
                )
            except Exception:
                state_text = None
            if state_text:
                try:
                    s99_text = await ssh_command(
                        target, user, pwd,
                        "cat /tmp/s99verify.json 2>/dev/null",
                        timeout=timeout,
                    )
                except Exception:
                    s99_text = None
                break

        verification = verify_mining_proof(
            state_text if state_text else None,
            s99_text if s99_text else None,
            state_json_path="/var/lib/dcentrald/state.json",
            s99verify_json_path="/tmp/s99verify.json",
        )

        # Map MiningProofStatus -> CheckStatus.
        # UNVERIFIABLE is not informational: Doctor cannot certify
        # DCENT_OS mining-proof. INFO would look healthy.
        status_map = {
            MiningProofStatus.PROVEN: CheckStatus.PASS,
            MiningProofStatus.PARTIAL: CheckStatus.WARNING,
            MiningProofStatus.FAILED: CheckStatus.FAIL,
            MiningProofStatus.UNVERIFIABLE: CheckStatus.WARNING,
        }
        status = status_map.get(verification.status, CheckStatus.WARNING)

        n_pass = len(
            [c for c in verification.checks if c.outcome.value == "pass"]
        )
        n_fail = len(
            [
                c
                for c in verification.checks
                if c.outcome.value in ("fail", "timeout")
            ]
        )
        if verification.status == MiningProofStatus.UNVERIFIABLE:
            summary = (
                "mining proof: unverifiable — cannot certify DCENT_OS "
                f"mining-PROVEN ({n_pass} pass / {n_fail} fail)"
            )
        else:
            summary = (
                f"mining proof: {verification.status.value} — "
                f"{n_pass} pass / {n_fail} fail"
            )
        return DoctorCheckResult(
            name="verify_mining",
            status=status,
            summary=summary,
            evidence=verification.to_dict(),
            suggested_next_command=(
                f"dcent verify-mining {target} --wait 180"
                if verification.status == MiningProofStatus.UNVERIFIABLE
                else None
            ),
            elapsed_s=time.monotonic() - start,
        )
    except Exception as exc:  # noqa: BLE001
        return DoctorCheckResult(
            name="verify_mining",
            status=CheckStatus.ERROR,
            summary=f"verify_mining raised {type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
            elapsed_s=time.monotonic() - start,
        )


# Donation config locations on a DCENT_OS target, in authority order
# (operator-edited /data wins over the shipped /etc default).
_DONATION_CONFIG_CANDIDATES = ("/data/dcentrald.toml", "/etc/dcentrald.toml")

# Canonical D-Central fund link — surfaced on every donation-status row so
# the "0% default + fund development" posture is always one hop away
# (workspace HARD RULE: fund link on every public surface).
DCENT_FUND_URL = "https://d-central.tech/fund/"


def _parse_donation_section(toml_text: str) -> dict[str, Optional[str]]:
    """Best-effort parse of the ``[donation]`` section keys we report.

    Deliberately tiny: doctor must never grow a full TOML dependency for
    one status line. Returns only ``enabled`` / ``percent`` / ``pool_url``
    (values as raw strings; None when absent).
    """
    out: dict[str, Optional[str]] = {"enabled": None, "percent": None, "pool_url": None}
    in_section = False
    for line in toml_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_section = stripped == "[donation]"
            continue
        if not in_section or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key = key.strip()
        if key in out:
            out[key] = value.strip().strip('"').strip("'") or None
    return out


async def _check_donation_status(
    target: str, password: Optional[str], timeout: float
) -> DoctorCheckResult:
    """C6 (2026-09-01): report the DCENT_OS donation posture.

    DCENT_OS ships 0% (donation disabled) by default; this row makes the
    posture visible in the unified doctor report: which config file was
    read, whether donation is on or off, at what percent, and the fund
    link for operators who want to support development without opting
    their hashrate in.

    Read-only. Non-DCENT targets (no dcentrald.toml reachable) get a
    SKIPPED row, not an error — stock/VNish/Braiins/LuxOS legitimately
    have no such file.
    """
    start = time.monotonic()
    try:
        from dcent_toolbox.core.credentials import get_credentials
        from dcent_toolbox.core.miner import Miner
        from dcent_toolbox.transport.ssh import ssh_command

        miner = Miner(ip=target)
        section_text: Optional[str] = None
        config_path = ""

        # Best-effort credential cycling, mirroring _check_verify_mining.
        for user, pwd in get_credentials(miner.firmware, password=password):
            for candidate in _DONATION_CONFIG_CANDIDATES:
                try:
                    text = await ssh_command(
                        target,
                        user,
                        pwd,
                        f"sed -n '/^\\[donation\\]/,/^\\[/p' {candidate} 2>/dev/null",
                        timeout=timeout,
                    )
                except Exception:
                    text = None
                if text and "[donation]" in text:
                    section_text = text
                    config_path = candidate
                    break
            if section_text is not None:
                break

        if section_text is None:
            return DoctorCheckResult(
                name="donation_status",
                status=CheckStatus.SKIPPED,
                summary="no [donation] section reachable (not a DCENT_OS target?)",
                evidence={"fund_url": DCENT_FUND_URL},
                elapsed_s=time.monotonic() - start,
            )

        parsed = _parse_donation_section(section_text)
        enabled_raw = parsed["enabled"]
        percent_raw = parsed["percent"]
        enabled = enabled_raw is not None and enabled_raw.lower() == "true"
        try:
            percent = float(str(percent_raw)) if percent_raw is not None else None
        except ValueError:
            percent = None

        if enabled and percent and percent > 0:
            summary = (
                f"donation: ON at {percent:g}% (opt-in, time-sliced, always visible)"
            )
        elif enabled:
            summary = "donation: enabled at 0% — no hashrate is taken (0% default posture)"
        else:
            summary = "donation: OFF — 0% fee, no mandatory donation (firmware default)"

        return DoctorCheckResult(
            name="donation_status",
            status=CheckStatus.INFO,
            summary=summary,
            evidence={
                "config_path": config_path,
                "enabled": enabled if enabled_raw is not None else None,
                "percent": percent,
                "pool_url": parsed["pool_url"],
                "posture": "0% default, opt-in donation 1-5%",
                "fund_url": DCENT_FUND_URL,
            },
            elapsed_s=time.monotonic() - start,
        )
    except Exception as exc:  # noqa: BLE001
        return DoctorCheckResult(
            name="donation_status",
            status=CheckStatus.ERROR,
            summary=f"donation_status raised {type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
            elapsed_s=time.monotonic() - start,
        )


async def _check_credentials(
    target: str, password: Optional[str]
) -> DoctorCheckResult:
    start = time.monotonic()
    try:
        from dcent_toolbox.core.miner import Miner
        from dcent_toolbox.unlocks.password_crack import test_credentials

        miner = Miner(ip=target, ports_open=[22, 80, 4028])
        extra = [password] if password else None
        result = await test_credentials(
            miner, extra_passwords=extra, test_ssh=True, test_http=True
        )
        total = (
            len(result.ssh_creds)
            + len(result.http_creds)
            + len(result.http_digest_creds)
        )
        if total == 0:
            status = CheckStatus.WARNING
            summary = "no working credentials found"
            next_cmd = f"dcent unlock {target} --plan"
        else:
            status = CheckStatus.INFO
            summary = (
                f"{len(result.ssh_creds)} ssh · "
                f"{len(result.http_creds)} http-basic · "
                f"{len(result.http_digest_creds)} http-digest"
            )
            next_cmd = None
        return DoctorCheckResult(
            name="credentials",
            status=status,
            summary=summary,
            evidence=result.to_dict(),
            suggested_next_command=next_cmd,
            elapsed_s=time.monotonic() - start,
        )
    except Exception as exc:  # noqa: BLE001
        return DoctorCheckResult(
            name="credentials",
            status=CheckStatus.ERROR,
            summary=f"credentials raised {type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
            elapsed_s=time.monotonic() - start,
        )


async def _check_vnish_audit(
    target: str, password: Optional[str], firmware_label: str
) -> DoctorCheckResult:
    """Run the VNish security audit. Only meaningful when the
    fingerprint says we're looking at VNish-class firmware."""
    start = time.monotonic()
    try:
        from dcent_toolbox.core.miner import FirmwareType, Miner
        from dcent_toolbox.unlocks.vnish_security_audit import audit_miner

        miner = Miner(
            ip=target,
            firmware=FirmwareType.VNISH,
            ports_open=[22, 80, 4028],
        )
        report = await audit_miner(miner, password=password)
        n_critical = report.critical_count
        n_high = report.high_count
        n_total = len(report.findings)

        if n_critical:
            status = CheckStatus.BLOCKER
        elif n_high:
            status = CheckStatus.WARNING
        elif n_total:
            status = CheckStatus.INFO
        else:
            status = CheckStatus.PASS

        summary = (
            f"vnish audit: {n_total} findings "
            f"({n_critical} critical, {n_high} high)"
        )
        return DoctorCheckResult(
            name="vnish_audit",
            status=status,
            summary=summary,
            evidence=report.to_dict(),
            suggested_next_command=(
                f"dcent clean {target} --plan" if n_total else None
            ),
            elapsed_s=time.monotonic() - start,
        )
    except Exception as exc:  # noqa: BLE001
        return DoctorCheckResult(
            name="vnish_audit",
            status=CheckStatus.ERROR,
            summary=f"vnish_audit raised {type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
            elapsed_s=time.monotonic() - start,
        )


async def _check_vnish_probe(
    target: str, password: Optional[str]
) -> DoctorCheckResult:
    """Collect VNish API, config and identity-qualified EEPROM observations."""
    start = time.monotonic()
    try:
        from dcent_toolbox.core.miner import FirmwareType, Miner
        from dcent_toolbox.unlocks.vnish_probe import probe_vnish

        miner = Miner(
            ip=target,
            firmware=FirmwareType.VNISH,
            ports_open=[22, 80],
        )
        result = await probe_vnish(miner, password=password)
        n_eeprom = len(result.eeprom_data)
        n_config = len(result.config_files)
        summary = (
            f"vnish deep probe: api={bool(result.api_info)} "
            f"eeprom_headers={n_eeprom} config_files={n_config}. "
            + " ".join(result.eeprom_observations)
        )
        return DoctorCheckResult(
            name="vnish_probe",
            status=CheckStatus.INFO,
            summary=summary,
            evidence=result.to_dict(),
            elapsed_s=time.monotonic() - start,
        )
    except Exception as exc:  # noqa: BLE001
        return DoctorCheckResult(
            name="vnish_probe",
            status=CheckStatus.ERROR,
            summary=f"vnish_probe raised {type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
            elapsed_s=time.monotonic() - start,
        )


async def _check_esp_probe(target: str, timeout: float) -> DoctorCheckResult:
    """Fast HTTP ``/api/system/info`` Bitaxe / AxeOS probe.

    Every other doctor check is SSH/Antminer-only. A Bitaxe / ESP owner
    running the *canonical first step* would otherwise get a wall of
    SSH-auth-failed noise for a device that has no SSH at all. This probe
    runs FIRST and is read-only HTTP; when it detects a Bitaxe,
    :func:`run_doctor` short-circuits the SSH diagnostics and emits the
    ESP next-commands rail instead.

    Reuses ``install._probe_bitaxe`` (the same autoroute probe the
    installer uses), so DCENT_OS units that expose an AxeOS-compatible
    ``/api/system/info`` are correctly rejected (``dcentos-not-bitaxe``)
    and never mis-routed onto the ESP rail.
    """
    start = time.monotonic()
    try:
        # Lazy import: install.py depends on core.* — importing it at module
        # load time would invert the layering and risk a cycle. Function-level
        # import keeps core importable standalone.
        from dcent_toolbox.cli.commands.install import _probe_bitaxe

        probe = await _probe_bitaxe(target, timeout=min(timeout, 3.0))
        if getattr(probe, "is_bitaxe", False):
            board = probe.device_model or probe.board_target or "bitaxe"
            return DoctorCheckResult(
                name="esp_probe",
                status=CheckStatus.INFO,
                summary=f"Bitaxe/AxeOS detected ({board}) — ESP rail",
                evidence={
                    "is_bitaxe": True,
                    "board_target": probe.board_target,
                    "device_model": probe.device_model,
                    "evidence": probe.evidence,
                },
                elapsed_s=time.monotonic() - start,
            )
        return DoctorCheckResult(
            name="esp_probe",
            status=CheckStatus.SKIPPED,
            summary=f"not a Bitaxe/AxeOS HTTP target ({probe.evidence})",
            evidence={"is_bitaxe": False, "evidence": probe.evidence},
            elapsed_s=time.monotonic() - start,
        )
    except Exception as exc:  # noqa: BLE001
        return DoctorCheckResult(
            name="esp_probe",
            status=CheckStatus.SKIPPED,
            summary=f"esp_probe inconclusive ({type(exc).__name__}: {exc})",
            elapsed_s=time.monotonic() - start,
        )


def _esp_suggested_commands(target: str, device_model: str, board_target: str) -> list[str]:
    """ESP/Bitaxe next-commands rail — NOT the SSH/unlock noise an Antminer
    target gets. Mirrors the README/help ESP install rail."""
    model_token = (device_model or board_target or "").strip().lower()
    if model_token:
        fw_name = f"dcentaxe-bitaxe-{model_token}-update.bin"
    else:
        fw_name = "<board>-update.bin"
    return [
        # Running-device OTA autoroute (dry-run first; the installer detects
        # the Bitaxe and routes to the ESP OTA path).
        f"dcent install {target} -f {fw_name} --dry-run",
        # First USB factory flash path.
        "dcent flash --list-ports",
        # Guided wizard (open the TUI, then Ctrl+Shift+A for the Axe wizard).
        "dcent tui   # then Ctrl+Shift+A: DCENT_axe install wizard",
        # Get firmware: the signed package + companion manifest live in the release.
        "# Get firmware: no published HTTPS URL. Name the file with "
        "`dcent artifact` and inspect it locally "
        "(OTA/USB .bin needs its companion signed manifest + DCENT_OTA_PUBLIC_KEY_HEX)",
        # Read-only status still works over HTTP on a Bitaxe.
        f"dcent info {target}",
    ]


def _check_artifact_state(
    target: str, board_family: str, firmware_label: str
) -> DoctorCheckResult:
    """Inspect any cached install artifact directory under
    ``./artifacts/<ip>/``. Optional; sync; never crashes."""
    try:
        from pathlib import Path

        from dcent_toolbox.core.miner import FirmwareType, Miner
        from dcent_toolbox.unlocks.firmware_backup import (
            inspect_amlogic_artifact_state,
        )

        # We classify the miner based on the fingerprint we just took.
        # The artifact-state functions need a Miner object plus a path.
        try:
            firmware_enum = FirmwareType(firmware_label)
        except (ValueError, KeyError):
            firmware_enum = FirmwareType.UNKNOWN

        miner = Miner(ip=target, firmware=firmware_enum)
        # Relative to cwd — resolve so the evidence dict shows the real
        # path and a wrong-cwd miss is visible in debug logs rather than
        # silently appearing as "no artifacts found".
        artifact_dir = (Path("artifacts") / target).resolve()
        _log.debug("artifact_state probe path: %s", artifact_dir)

        if "amlogic" in board_family or board_family == "am3-aml":
            state, guidance = inspect_amlogic_artifact_state(miner, artifact_dir)
            return DoctorCheckResult(
                name="artifact_state",
                status=CheckStatus.INFO,
                summary=f"amlogic artifact state: {state}",
                evidence={
                    "kind": "amlogic",
                    "artifact_dir": str(artifact_dir),
                    "state": state,
                    "guidance": guidance,
                },
            )
        if "cv1835" in board_family or "cvitek" in board_family:
            return DoctorCheckResult(
                name="artifact_state",
                status=CheckStatus.SKIPPED,
                summary="CV1835 artifact lane NOT IMPLEMENTED",
                evidence={
                    "kind": "cv1835",
                    "artifact_dir": str(artifact_dir),
                    "state": "not_implemented",
                    "guidance": (
                        "Hardware detection is retained for diagnostics, but no "
                        "artifact, runtime, install, update, or recovery authority exists."
                    ),
                },
            )
        return DoctorCheckResult(
            name="artifact_state",
            status=CheckStatus.SKIPPED,
            summary=(
                f"no artifact-state inspector for board_family={board_family!r}"
            ),
        )
    except Exception as exc:  # noqa: BLE001
        return DoctorCheckResult(
            name="artifact_state",
            status=CheckStatus.ERROR,
            summary=f"artifact_state raised {type(exc).__name__}: {exc}",
            error=f"{type(exc).__name__}: {exc}",
        )


# --- public orchestrator ----------------------------------------------------


def _is_vnish_firmware(firmware_label: str, fingerprint_evidence: dict) -> bool:
    if firmware_label and "vnish" in firmware_label.lower():
        return True
    # Fingerprint sometimes carries an extra hint.
    for unlock in fingerprint_evidence.get("unlocks", []) or []:
        if "vnish" in (unlock.get("name", "") + unlock.get("notes", "")).lower():
            return True
    return False


def cannot_certify_mining_proof(report: DoctorReport) -> bool:
    """True when Doctor cannot certify DCENT_OS mining-PROVEN.

    Used by the CLI exit code so automation cannot treat unverifiable
    mining-proof as success.
    """

    for check in report.checks:
        if check.name != "verify_mining":
            continue
        if check.status == CheckStatus.FAIL:
            return True
        if check.status != CheckStatus.WARNING:
            continue
        summary = (check.summary or "").lower()
        evidence = check.evidence or {}
        if "unverifiable" in summary or evidence.get("status") == "unverifiable":
            return True
    return False


def doctor_refuses_writes(report: DoctorReport | None) -> bool:
    """True when Recovery/install writes must not launch from this report.

    Process exit may still be 0 for offline ``error`` rows (diagnostic).
    Write admission is stricter: preflight, fingerprint, credentials,
    or verify_mining ERROR means we cannot trust identity, access, or
    mining-proof enough to start a write. Fingerprint WARNING is the
    unidentified board (UNKNOWN). Fingerprint SKIPPED means we have no
    Antminer board identity (including the Bitaxe ESP short-circuit —
    Recovery NAND/install is the wrong path). Unverifiable mining-proof
    alone on a known board (stock unit, no DCENT_OS yet) does not refuse
    stock install.
    """

    if report is None:
        return True
    counts = getattr(report, "severity_counts", None)
    if counts is not None and getattr(counts, "blocker", 0) > 0:
        return True
    for check in getattr(report, "checks", None) or ():
        name = getattr(check, "name", "")
        status = getattr(check, "status", None)
        if name == "fingerprint" and status in (
            CheckStatus.WARNING,
            CheckStatus.SKIPPED,
        ):
            return True
        if name not in {
            "preflight",
            "fingerprint",
            "verify_mining",
            "credentials",
        }:
            continue
        if status == CheckStatus.ERROR:
            return True
    return False


def doctor_exit_code(reports: list[DoctorReport] | tuple[DoctorReport, ...]) -> int:
    """Fail-closed process status for ``dcent doctor``.

    2 — a BLOCKER is present (do not proceed).
    1 — mining-proof cannot be certified (unverifiable WARNING or FAIL).
    0 — no blocker and mining-proof is not an unverifiable refuse.
    Offline ``error`` rows alone do not fail the process.
    """

    if any(report.severity_counts.blocker > 0 for report in reports):
        return 2
    if any(cannot_certify_mining_proof(report) for report in reports):
        return 1
    return 0


def _derive_severity_counts(checks: list[DoctorCheckResult]) -> SeverityCounts:
    counts = SeverityCounts()
    for c in checks:
        if c.status == CheckStatus.BLOCKER:
            counts.blocker += 1
        elif c.status == CheckStatus.WARNING:
            counts.warning += 1
        elif c.status == CheckStatus.INFO:
            counts.info += 1
        elif c.status == CheckStatus.FAIL:
            counts.fail += 1
        elif c.status == CheckStatus.ERROR:
            counts.error += 1
        elif c.status == CheckStatus.PASS:
            counts.pass_ += 1
        elif c.status == CheckStatus.SKIPPED:
            counts.skipped += 1
    return counts


_COMMIT_FLAGS = frozenset({"--yes", "--confirm-bricked"})
_PLAN_ONLY_DCENT = frozenset({"unlock", "clean", "backup"})


def sanitize_next_command(cmd: str | None) -> str:
    """Strip commit flags. Force ``--plan`` on write-capable dcent commands.

    Doctor/recover next-actions must not be copy-paste destructive.
    ``dcent unlock`` / ``dcent clean`` / ``dcent backup`` default to
    contacting or mutating unless planned.
    """

    if not cmd:
        return ""
    cleaned = [part for part in str(cmd).split() if part not in _COMMIT_FLAGS]
    if (
        len(cleaned) >= 2
        and cleaned[0] == "dcent"
        and cleaned[1] in _PLAN_ONLY_DCENT
        and "--plan" not in cleaned
        and "--dry-run" not in cleaned
    ):
        cleaned.append("--plan")
    return " ".join(cleaned)


def sanitize_suggested_commands(cmds: list[str] | tuple[str, ...] | None) -> list[str]:
    """Sanitize a next-action list. Used by doctor, recover, and Recovery TUI."""

    seen: set[str] = set()
    out: list[str] = []
    for cmd in cmds or ():
        cleaned = sanitize_next_command(cmd)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def _derive_suggested_commands(
    target: str, checks: list[DoctorCheckResult]
) -> list[str]:
    """Build the ordered list of suggested next commands.

    Strategy:
    1. Walk checks in order; collect each ``suggested_next_command``.
    2. Append doctor-derived suggestions based on evidence (dsPIC
       fw=0x86, missing SSH auth, no s99verify.json, etc.).
    3. Sanitize + deduplicate while preserving order.
    """
    suggestions: list[str] = []

    for c in checks:
        if c.suggested_next_command:
            suggestions.append(c.suggested_next_command)

    # Inspect preflight evidence for hardware-specific blockers.
    preflight = next((c for c in checks if c.name == "preflight"), None)
    if preflight is not None:
        ev = preflight.evidence or {}
        # Suggest the dsPIC fw=0x86 recovery when preflight saw a degraded
        # controller — scan BOTH the short-form dspic_probe AND the framed
        # dspic_framed dict (am2 lab units report 0x86 only in the framed reply;
        # the short-form read returns the 0xff artifact). Mirrors
        # preflight.check_hardware_identity's BLOCKER condition.
        dspic_probe = ev.get("dspic_probe", {}) or {}
        dspic_framed = ev.get("dspic_framed", {}) or {}
        fw86_addr = None
        for addr, raw in dspic_probe.items():
            if isinstance(raw, str) and raw.lower() == "0x86":
                fw86_addr = addr
                break
        if fw86_addr is None:
            from dcent_toolbox.core.preflight import parse_framed_fw_byte
            for addr, framed_reply in dspic_framed.items():
                if isinstance(framed_reply, str) and parse_framed_fw_byte(framed_reply) == "0x86":
                    fw86_addr = addr
                    break
        if fw86_addr is not None:
            # pic-recovery is an on-miner binary: --bus/--addr/--dspic-platform
            # (NO --target IP — it is silently ignored; a MISSING
            # --dspic-platform hard-errors, so emit a placeholder the
            # operator must fill when board_family=am2 can't disambiguate
            # the SKU). Never emit --confirm-bricked as a next-action.
            model = str(ev.get("model") or "").lower()
            bt = str(ev.get("board_target") or "").lower()
            if "s17" in (model + bt):
                dplat = "am2-s17"
            elif "s19jpro" in (model + bt) or "s19j" in (model + bt):
                dplat = "am2-s19jpro-zynq"
            elif "s19pro" in (model + bt) or "s19" in (model + bt):
                dplat = "am2-s19pro"
            else:
                dplat = "<dspic-platform: am2-s17|am2-s19pro|am2-s19jpro-zynq>"
            suggestions.append(
                f"pic-recovery dspic-jump-to-app --bus 0 "
                f"--addr {fw86_addr} --dspic-platform {dplat}"
            )

        # If preflight couldn't gather state at all, suggest both causes'
        # remediations: try the known default passwords, then the plan that
        # enables SSH on firmware that shipped with it disabled.
        if (
            preflight.status == CheckStatus.ERROR
            and "unreachable" in (preflight.summary or "").lower()
        ):
            suggestions.append(f"dcent password {target}")
            suggestions.append(f"dcent unlock {target} --plan")

    # If verify_mining returned UNVERIFIABLE because the artifacts were
    # missing, suggest the wait-mode invocation.
    verify = next((c for c in checks if c.name == "verify_mining"), None)
    if verify is not None and verify.status in (
        CheckStatus.INFO,
        CheckStatus.WARNING,
        CheckStatus.FAIL,
    ):
        if "unverifiable" in (verify.summary or "").lower():
            suggestions.append(f"dcent verify-mining {target} --wait 180")

    # Fingerprint says VNish + we ran the audit -> suggest clean.
    audit = next((c for c in checks if c.name == "vnish_audit"), None)
    if audit is not None and audit.status in (
        CheckStatus.BLOCKER,
        CheckStatus.WARNING,
    ):
        suggestions.append(f"dcent clean {target} --plan")

    # No credentials worked -> unlock + password recovery.
    creds = next((c for c in checks if c.name == "credentials"), None)
    if creds is not None and creds.status == CheckStatus.WARNING:
        suggestions.append(f"dcent password {target}")
        suggestions.append(f"dcent unlock {target} --plan")

    # V2-M3 — firmware-keyed "what's next" footer.
    #
    # A healthy, SSH-reachable BraiinsOS+/LuxOS/VNish unit otherwise only
    # gets the generic ``dcent info``/``dcent fingerprint`` closers and no
    # path toward the install/unlock journey that is the whole reason the
    # operator ran doctor. Read the firmware + board_family that
    # ``run_doctor`` already derived from the preflight evidence (we do not
    # change the DoctorReport schema — only consult fields that exist).
    #
    # This is conservative: a SUGGESTION string only, never an auto-action,
    # no device contact, no gate softened. ``--explain`` is read-only and
    # does not flash. The generic closers stay after it.
    if preflight is not None and preflight.status != CheckStatus.ERROR:
        ev = preflight.evidence or {}
        firmware_label = str(ev.get("firmware_type") or "").lower()
        board_family = str(ev.get("board_family") or "").lower()
        board_target = str(
            ev.get("board_target") or ev.get("model") or ""
        ).lower()
        # P0 S19k honesty: board_family coarse BEFORE install advice; branch
        # AML vs CV vs XIL; Braiins → Track1 helper; never password dry-run
        # ready; never mining admit.
        try:
            from dcent_toolbox.core.s19k_honesty import (
                is_s19k_board_target,
                is_s19k_model_token,
                s19k_doctor_footer_lines,
            )

            if is_s19k_board_target(board_target) or is_s19k_model_token(
                str(ev.get("model") or "")
            ) or "s19k" in board_target:
                for line in s19k_doctor_footer_lines(
                    target_ip=target,
                    board_family=board_family,
                    board_target=board_target,
                    firmware=firmware_label,
                ):
                    suggestions.append(line)
                # Skip generic install/unlock suggestions that overclaim.
                # Fall through to info/fingerprint closers only.
                firmware_label = "__s19k_honesty_handled__"
        except Exception:  # noqa: BLE001 — doctor must never crash
            pass
        if firmware_label in ("braiinsos", "luxos", "vnish"):
            # LuxOS am3-bb has a specific uninstall-then-SD route; surface
            # the route hint when the report exposes that board_family.
            if firmware_label == "luxos" and "am3-bb" in board_family:
                suggestions.append(
                    f"dcent install {target} --route "
                    f"luxos-am3-bb-uninstall-then-stock-sd_first_boot"
                )
            suggestions.append(f"dcent install --list-routes --explain {target}")
        elif firmware_label == "stock":
            # Stock Bitmain needs the unlock before any install path.
            suggestions.append(f"dcent unlock {target} --plan")
            suggestions.append(f"dcent install --list-routes --explain {target}")

    # Always-on default closers — gentle, generic next-steps.
    suggestions.append(f"dcent info {target}")
    suggestions.append(f"dcent fingerprint {target}")

    # Sanitize then dedupe preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for s in suggestions:
        cleaned = sanitize_next_command(s)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


async def _check_dashboard_tls(target: str, timeout: float, pin: Optional[str]) -> DoctorCheckResult:
    from dcent_toolbox.core.dashboard_tls import inspect_dashboard_tls
    try:
        evidence = await asyncio.to_thread(
            inspect_dashboard_tls, target, expected_pin=pin, timeout=min(timeout, 5.0))
        verified = evidence["pin_verified"]
        return DoctorCheckResult(
            name="dashboard_tls", status=CheckStatus.PASS if verified else CheckStatus.WARNING,
            summary=("Dashboard certificate matches the supplied pin" if verified else
                     "Certificate observed; compare SHA-256 with the miner console before trusting it"),
            evidence=evidence)
    except Exception as exc:  # noqa: BLE001 â€” a failed peer must remain reportable
        return DoctorCheckResult(name="dashboard_tls", status=CheckStatus.FAIL,
                                 summary=str(exc), error=type(exc).__name__)


async def run_doctor(
    target: str,
    mode: str = "full",
    deep: bool = False,
    credentials: bool = False,
    password: Optional[str] = None,
    timeout: float = 20.0,
    tls_pin: Optional[str] = None,
) -> DoctorReport:
    """Run the full diagnostic orchestrator against one target.

    Parameters
    ----------
    target
        IP or hostname of the miner.
    mode
        ``"quick"`` skips credential cracking + deep VNish probe +
        ssh-enabler probes. ``"full"`` (default) runs them.
    deep
        Force the deep VNish probe even in quick mode.
    credentials
        Force the credential matrix even in quick mode.
    password
        Default SSH/HTTP password override; passed to every sub-check.
    timeout
        Per-SSH-command timeout (seconds). 20s is enough for a slow
        am3-bb but not so long it stalls a hung host.

    Returns
    -------
    DoctorReport
        Always present, even on total failure. ``severity_counts.error``
        will be non-zero in that case.
    """
    if mode not in ("quick", "full"):
        raise ValueError(f"mode must be 'quick' or 'full', got {mode!r}")

    do_credentials = credentials or (mode == "full")
    do_deep_probe = deep  # opt-in regardless of mode

    # An explicit identity constraint is checked before any classification or
    # credential probe. A failed pin cannot disappear behind the ESP early return.
    pinned_check = await _check_dashboard_tls(target, timeout, tls_pin) if tls_pin is not None else None
    if pinned_check is not None and pinned_check.status != CheckStatus.PASS:
        return DoctorReport(
            target_ip=target,
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            mode=mode, checks=[pinned_check],
            severity_counts=_derive_severity_counts([pinned_check]),
            suggested_next_commands=[])

    # Phase 0 — fast HTTP Bitaxe/AxeOS probe. Doctor is documented as the
    # canonical first step for ANY miner, but every other check is
    # SSH/Antminer-only. Run a read-only HTTP probe first so a Bitaxe / ESP
    # owner gets the ESP rail instead of SSH-auth-failed noise. DCENT_OS
    # units (AxeOS-compatible /api/system/info) are rejected by the probe, so
    # this never short-circuits a real Antminer-class target.
    esp_check = await _check_esp_probe(target, timeout)
    if esp_check.status == CheckStatus.INFO and esp_check.evidence.get("is_bitaxe"):
        device_model = str(esp_check.evidence.get("device_model") or "")
        board_target = str(esp_check.evidence.get("board_target") or "")
        esp_board_family = "esp32-bitaxe"
        # Explain (don't silently drop) why the SSH diagnostics were skipped.
        ssh_skips = [
            DoctorCheckResult(
                name=name,
                status=CheckStatus.SKIPPED,
                summary="Bitaxe/ESP target — SSH/Antminer diagnostics N/A (HTTP-only device)",
            )
            for name in (
                "preflight",
                "fingerprint",
                "verify_mining",
                "donation_status",
                "credentials",
                "vnish_audit",
                "vnish_probe",
                "artifact_state",
            )
        ]
        all_checks = ([pinned_check] if pinned_check is not None else []) + [esp_check] + ssh_skips
        report = DoctorReport(
            target_ip=target,
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            mode=mode,
            board_family=esp_board_family,
            firmware="bitaxe",
            severity_counts=_derive_severity_counts(all_checks),
            checks=all_checks,
            suggested_next_commands=sanitize_suggested_commands(
                _esp_suggested_commands(target, device_model, board_target)
            ),
        )
        return report

    # Phase 1 — the three always-on checks run concurrently; we need
    # their results to gate the conditional checks (vnish audit +
    # artifact state). asyncio.gather makes the concurrent intent
    # explicit and collects all results/exceptions before we proceed.
    raw_phase1 = await asyncio.gather(
        _check_preflight(target, password, timeout),
        _check_fingerprint(target, password),
        _check_verify_mining(target, password, timeout),
        _check_donation_status(target, password, timeout),
        return_exceptions=True,
    )

    phase1: list[DoctorCheckResult] = []
    for item in raw_phase1:
        if isinstance(item, BaseException):
            # Belt-and-suspenders — sub-checks already catch everything,
            # but gather surfaces any uncaught exception here.
            exc = item
            phase1.append(
                DoctorCheckResult(
                    name="orchestrator",
                    status=CheckStatus.ERROR,
                    summary=f"task raised: {type(exc).__name__}: {exc}",
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
        else:
            phase1.append(item)

    # Pull derived classification from phase-1 evidence.
    preflight_res = next((c for c in phase1 if c.name == "preflight"), None)
    fingerprint_res = next((c for c in phase1 if c.name == "fingerprint"), None)
    board_family = "unknown"
    firmware_label = "unknown"
    if preflight_res is not None:
        ev = preflight_res.evidence or {}
        board_family = ev.get("board_family") or "unknown"
        firmware_label = ev.get("firmware_type") or "unknown"
    fingerprint_evidence = (
        fingerprint_res.evidence if fingerprint_res is not None else {}
    )
    is_vnish = _is_vnish_firmware(firmware_label, fingerprint_evidence)

    # Inspect DCENT_OS only; an explicit pin also requests this check when
    # classification failed. An observed fingerprint is not automatic trust.
    if pinned_check is not None:
        phase1.append(pinned_check)
    elif "dcent" in firmware_label.lower():
        phase1.append(await _check_dashboard_tls(target, timeout, None))

    # Phase 2 — conditional checks in parallel.
    phase2_tasks: list[asyncio.Task] = []
    phase2_names: list[str] = []

    if do_credentials:
        phase2_tasks.append(
            asyncio.create_task(_check_credentials(target, password))
        )
        phase2_names.append("credentials")
    if is_vnish:
        phase2_tasks.append(
            asyncio.create_task(
                _check_vnish_audit(target, password, firmware_label)
            )
        )
        phase2_names.append("vnish_audit")
    if is_vnish and do_deep_probe:
        phase2_tasks.append(
            asyncio.create_task(_check_vnish_probe(target, password))
        )
        phase2_names.append("vnish_probe")

    phase2: list[DoctorCheckResult] = []
    for task, name in zip(phase2_tasks, phase2_names):
        try:
            phase2.append(await task)
        except Exception as exc:  # noqa: BLE001
            phase2.append(
                DoctorCheckResult(
                    name=name,
                    status=CheckStatus.ERROR,
                    summary=f"task raised: {type(exc).__name__}: {exc}",
                    error=f"{type(exc).__name__}: {exc}",
                )
            )

    # Inject explicit SKIPPED rows for the conditional checks the
    # operator didn't ask for. This makes the report's mode obvious.
    skipped_checks: list[DoctorCheckResult] = []
    if not do_credentials:
        skipped_checks.append(
            DoctorCheckResult(
                name="credentials",
                status=CheckStatus.SKIPPED,
                summary="--credentials not set (use --credentials to enable)",
            )
        )
    if not is_vnish:
        skipped_checks.append(
            DoctorCheckResult(
                name="vnish_audit",
                status=CheckStatus.SKIPPED,
                summary=f"firmware={firmware_label!r} is not VNish",
            )
        )
    if not (is_vnish and do_deep_probe):
        reason = (
            "--deep not set (use --deep to enable)"
            if is_vnish
            else f"firmware={firmware_label!r} is not VNish"
        )
        skipped_checks.append(
            DoctorCheckResult(
                name="vnish_probe",
                status=CheckStatus.SKIPPED,
                summary=reason,
            )
        )

    # Phase 3 — artifact state (sync, cheap).
    artifact_res = _check_artifact_state(target, board_family, firmware_label)

    all_checks = (
        [esp_check]
        + list(phase1)
        + list(phase2)
        + list(skipped_checks)
        + [artifact_res]
    )

    # Build the report envelope.
    counts = _derive_severity_counts(all_checks)
    suggested = _derive_suggested_commands(target, all_checks)
    honesty_fields: dict[str, Any] = {}
    report_board_family = board_family
    try:
        from dcent_toolbox.core.s19k_honesty import (
            is_s19k_board_target,
            is_s19k_model_token,
            s19k_honesty_flags,
        )

        bt = ""
        model = ""
        if preflight_res is not None:
            pev = preflight_res.evidence or {}
            bt = str(pev.get("board_target") or "")
            model = str(pev.get("model") or "")
        if (
            is_s19k_board_target(bt)
            or is_s19k_model_token(model)
            or "s19k" in (bt or board_family or "").lower()
        ):
            flags = s19k_honesty_flags(
                board_family=board_family,
                board_target=bt or board_family,
                firmware=firmware_label,
            )
            report_board_family = flags.board_family or board_family
            honesty_fields = {
                "s19k_honesty": flags.to_dict(),
                "customer_writable": flags.customer_writable,
                "flash_allowed": flags.flash_allowed,
                "route_status": flags.route_status,
                "mining_claimed": flags.mining_claimed,
            }
    except Exception:  # noqa: BLE001
        honesty_fields = {}

    report = DoctorReport(
        target_ip=target,
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        mode=mode,
        board_family=report_board_family,
        firmware=firmware_label,
        severity_counts=counts,
        checks=all_checks,
        suggested_next_commands=suggested,
        **honesty_fields,
    )
    return report


# --- batch helper -----------------------------------------------------------


async def run_doctor_batch(
    targets: list[str],
    mode: str = "full",
    deep: bool = False,
    credentials: bool = False,
    password: Optional[str] = None,
    timeout: float = 20.0,
    concurrency: int = 5,
    tls_pin: Optional[str] = None,
) -> list[DoctorReport]:
    """Run :func:`run_doctor` against many targets in parallel,
    capped at ``concurrency``.

    Per-target failures don't fail the whole batch — :func:`run_doctor`
    is already crash-proof so we just gather everything.
    """
    if concurrency < 1:
        concurrency = 1
    sem = asyncio.Semaphore(concurrency)

    async def one(ip: str) -> DoctorReport:
        async with sem:
            try:
                return await run_doctor(
                    ip,
                    mode=mode,
                    deep=deep,
                    credentials=credentials,
                    password=password,
                    timeout=timeout,
                    tls_pin=tls_pin,
                )
            except Exception as exc:  # noqa: BLE001
                # Belt-and-suspenders — run_doctor shouldn't ever raise.
                report = DoctorReport(
                    target_ip=ip,
                    timestamp=datetime.now(timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                    mode=mode,
                )
                report.checks.append(
                    DoctorCheckResult(
                        name="orchestrator",
                        status=CheckStatus.ERROR,
                        summary=f"run_doctor raised: {type(exc).__name__}: {exc}",
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
                report.severity_counts.error = 1
                report.suggested_next_commands = [f"dcent info {ip}"]
                return report

    return await asyncio.gather(*[one(t) for t in targets])
