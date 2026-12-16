# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-5b additional diagnostics + support wrappers.

Kept separate from :mod:`wrappers.diagnostics` so wave-5b can land
without touching existing wrappers. Four tools:

* ``diag-bundle`` — redacted support tarball builder (THE RECOMMENDED
  path for sharing logs with D-Central support; the wave-5b palette
  surfaces it prominently). Calls
  :func:`dcent_toolbox.cli.commands.diag.run_bundle`.
* ``monitor`` — serial-port log viewer. The CLI's underlying loop is
  intentionally interactive; the bridge wrapper drives a bounded
  read loop via pyserial directly and yields lines via ``on_log``.
* ``support`` — local-only support matrix dump
  (:func:`dcent_toolbox.cli.commands.support.run`).
* ``boot-phase`` — dcentrald cold-boot phase machine probe (HTTP GET to
  ``/api/boot/phase`` on the daemon).
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Callable, Optional

from dcent_toolbox.cli.commands import (
    boot_phase as cli_boot_phase,
    diag as cli_diag,
    support as cli_support,
)

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import (
    build_namespace,
    call_cli_handler,
    derive_states,
    make_result,
    parse_json_results,
)
from dcent_toolbox.tui.tools.wrappers import ToolEntry


# ---------------------------------------------------------------------------
# diag-bundle
# ---------------------------------------------------------------------------


_DIAG_BUNDLE_SPEC = ToolSpec(
    name="diag-bundle",
    title="Build redacted support bundle (RECOMMENDED for support tickets)",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec(
            "output",
            "path",
            description=(
                "Output path (default: dcent-diag-bundle-<host>-<date>.tar.gz "
                "in CWD)"
            ),
        ),
        ArgSpec(
            "redact",
            "bool",
            default=True,
            description=(
                "Apply redaction (DEFAULT, recommended for support tickets)"
            ),
        ),
        ArgSpec(
            "no_redact",
            "bool",
            default=False,
            description=(
                "LAB ONLY: skip redaction. Wallets, pool creds, public IPs, "
                "MACs appear in cleartext. Never share an unredacted bundle."
            ),
        ),
        ArgSpec(
            "user",
            "str",
            default="root",
            description="SSH username (default: root)",
        ),
        ArgSpec(
            "ssh_timeout",
            "float",
            default=15.0,
            description="Per-command SSH timeout (s)",
        ),
    ),
    description=(
        "RECOMMENDED support-ticket path. SSH to miner, pull "
        "dcentrald.log + journalctl + dmesg + cpuinfo + kernel I2C inventory + "
        "ip/uptime/hostname, redact wallets / pool creds / public IPs / "
        "MACs, archive to .tar.gz. Never paste raw logs into issues — "
        "they leak your wallet."
    ),
    applies_to_firmware=(),  # general diagnostics across all firmwares
    category="diagnostics",
)


async def _run_diag_bundle(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    # `no_redact=True` overrides `redact=True`. This matches the CLI:
    # --no-redact flips the boolean off; otherwise default is redact=True.
    redact = bool(args.get("redact", True))
    if args.get("no_redact"):
        redact = False
    ns = build_namespace(
        targets=list(targets),
        output=args.get("output"),
        redact=redact,
        user=args.get("user", "root"),
        ssh_timeout=float(args.get("ssh_timeout", 15.0)),
        dry_run=plan_only,
        password=args.get("password"),
        output_format="json",
    )
    captured = await call_cli_handler(cli_diag.run_bundle, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state_map = {
        "dry_run_ready": ("dry_run_ready", "not_target_contacted", "none"),
        "bundle_written": (
            "bundle_written",
            "local_artifact_redacted" if redact
            else "local_artifact_unredacted_lab_only",
            "read",
        ),
        "target_unreachable": (
            "target_unreachable",
            "target_unreachable",
            "read",
        ),
        "failed": ("failed", "target_unreachable", "read"),
    }
    if rows:
        first_state = str(rows[0].get("diag_state", ""))
        triple = state_map.get(first_state, ("completed", "target_observed", "read"))
    else:
        triple = (
            "dry_run_ready" if plan_only else "failed",
            "not_target_contacted" if plan_only else "target_unreachable",
            "none" if plan_only else "read",
        )

    successes = [
        r.get("diag_state") in ("bundle_written", "dry_run_ready") for r in rows
    ]
    ok = bool(rows) and all(successes)
    state, scope, contact = triple
    if plan_only:
        state, scope, contact = "dry_run_ready", "not_target_contacted", "none"
        ok = True

    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would build redacted support bundle" if plan_only
            else (
                f"Support bundle built for {len(rows)} target(s)"
                if rows
                else f"diag-bundle failed across {len(targets)} target(s)"
            )
        ),
        rows=rows,
        raw_output=captured,
        device_contact=contact,  # type: ignore[arg-type]
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# monitor
# ---------------------------------------------------------------------------


_MONITOR_SPEC = ToolSpec(
    name="monitor",
    title="Serial log viewer (bounded read for TUI)",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec(
            "serial_port",
            "str",
            required=True,
            description="Serial port (COM3 / /dev/ttyUSB0)",
        ),
        ArgSpec(
            "baud",
            "int",
            default=115200,
            description="Baud rate",
        ),
        ArgSpec(
            "duration_seconds",
            "float",
            default=5.0,
            description=(
                "Read window in seconds (DEVIATION from CLI: bridge "
                "exits after this elapses; the CLI streams until Ctrl+C)"
            ),
        ),
        ArgSpec(
            "max_lines",
            "int",
            default=200,
            description="Cap captured lines (safety against runaway logs)",
        ),
    ),
    description=(
        "Bounded serial log capture. DEVIATION: the CLI's monitor command "
        "is a continuous interactive stream; the bridge runs a "
        "time-and-line-bounded read so it fits the TUI snapshot model. "
        "Lines yield via on_log; full text in raw_output."
    ),
    applies_to_firmware=(),  # serial monitor works across all firmwares
    category="diagnostics",
)


def _monitor_read(
    serial_port: str,
    baud: int,
    duration: float,
    max_lines: int,
    on_log: Optional[Callable[[str], None]],
) -> tuple[list[str], Optional[str]]:
    """Blocking helper — opens pyserial, reads bounded lines, returns
    ``(lines, error)``. Run inside ``asyncio.to_thread``.
    """
    try:
        import serial  # type: ignore
    except ImportError:
        return [], 'pyserial not installed — run `pip install -e ".[esp]"` from the source checkout'

    try:
        ser = serial.Serial(serial_port, baud, timeout=0.1)
    except Exception as exc:
        return [], f"failed to open {serial_port}: {exc}"

    lines: list[str] = []
    deadline = time.monotonic() + duration
    try:
        while time.monotonic() < deadline and len(lines) < max_lines:
            try:
                raw = ser.readline()
            except Exception as exc:
                return lines, f"serial read error: {exc}"
            if not raw:
                continue
            try:
                text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            except Exception:
                text = raw.hex()
            if not text:
                continue
            lines.append(text)
            if on_log is not None:
                on_log(text)
    finally:
        try:
            ser.close()
        except Exception:
            pass
    return lines, None


async def _monitor_read_async(
    serial_port: str,
    baud: int,
    duration: float,
    max_lines: int,
    on_log: Optional[Callable[[str], None]],
) -> tuple[list[str], Optional[str]]:
    """asyncio.to_thread wrapper around the blocking pyserial read."""
    return await asyncio.to_thread(
        _monitor_read,
        serial_port,
        baud,
        duration,
        max_lines,
        on_log,
    )


async def _run_monitor(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    serial_port = args.get("serial_port")
    if not serial_port:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="monitor requires --serial_port",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="missing serial_port",
        )
    baud = int(args.get("baud", 115200))
    duration = float(args.get("duration_seconds", 5.0))
    max_lines = int(args.get("max_lines", 200))

    lines, error = await _monitor_read_async(
        serial_port, baud, duration, max_lines, on_log
    )

    if error:
        return make_result(
            ok=False,
            proof_ladder_state="target_unreachable",
            proof_scope="target_unreachable",
            summary=f"monitor failed on {serial_port}: {error}",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[serial_port],
            error=error,
        )

    rows = [{"line": ln, "index": i} for i, ln in enumerate(lines)]
    return make_result(
        ok=True,
        proof_ladder_state="serial_observed",
        proof_scope="target_observed",
        summary=(
            f"monitor: captured {len(lines)} line(s) from {serial_port} "
            f"over {duration:.1f}s"
        ),
        rows=rows,
        raw_output="\n".join(lines),
        device_contact="read",
        targets=[serial_port],
    )


# ---------------------------------------------------------------------------
# support
# ---------------------------------------------------------------------------


_SUPPORT_SPEC = ToolSpec(
    name="support",
    title="Show generated support matrix (local-only)",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(),
    description=(
        "Show the support matrix built from shipped backend metadata and "
        "test-backed planner truth. device_contact: none — local-only."
    ),
    applies_to_firmware=(),  # local-only, no device contact
    category="firmware",
)


async def _run_support(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    ns = build_namespace(output_format="json")
    captured = await call_cli_handler(cli_support.run, ns, on_log=on_log)
    return make_result(
        ok=True,
        proof_ladder_state="local_artifact_only",
        proof_scope="local_artifact_only",
        summary="Support matrix dumped (local-only)",
        rows=[],
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


# ---------------------------------------------------------------------------
# boot-phase
# ---------------------------------------------------------------------------


_BOOT_PHASE_SPEC = ToolSpec(
    name="boot-phase",
    title="Show / watch dcentrald cold-boot phase",
    risk="read",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec(
            "phase",
            "choice",
            default="",
            choices=(
                "",
                "starting",
                "hal_init",
                "psu_init",
                "pic_handshake",
                "asic_enum",
                "asic_open_core",
                "baud_upgrade",
                "stratum_connect",
                "mining",
                "error",
            ),
            description=(
                "(Documentation only) expected terminal substate; not "
                "enforced by the CLI handler"
            ),
        ),
        ArgSpec(
            "timeout",
            "int",
            default=5,
            description="HTTP request timeout (s)",
        ),
        ArgSpec(
            "port",
            "int",
            default=8080,
            description="dcentrald API port",
        ),
        ArgSpec(
            "watch",
            "bool",
            default=False,
            description=(
                "Watch transitions (bounded by max_iterations to keep "
                "the bridge well-behaved)"
            ),
        ),
        ArgSpec(
            "interval",
            "float",
            default=1.0,
            description="Watch polling cadence (s)",
        ),
        ArgSpec(
            "max_iterations",
            "int",
            default=30,
            description=(
                "Cap on watch polls (TUI safety: the CLI default is "
                "unbounded; we bound it)"
            ),
        ),
    ),
    description=(
        "Read-only probe of dcentrald's cold-boot phase machine. "
        "GET /api/boot/phase. device_contact: read."
    ),
    applies_to_firmware=(),  # dcentrald is firmware-agnostic surface
    category="diagnostics",
)


async def _run_boot_phase(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    if not targets:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="boot-phase requires a target IP",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets",
        )
    target = targets[0]
    ns = build_namespace(
        miner_ip=target,
        watch=bool(args.get("watch", False)),
        interval=float(args.get("interval", 1.0)),
        timeout=float(args.get("timeout", 5)),
        port=int(args.get("port", 8080)),
        max_iterations=int(args.get("max_iterations", 30)),
        output_format="json",
    )
    captured = await call_cli_handler(cli_boot_phase.run, ns, on_log=on_log)
    observed_rows: list[dict[str, Any]] = []
    last_payload: dict[str, Any] = {}
    for chunk in captured.strip().splitlines():
        try:
            obj = json.loads(chunk)
            if isinstance(obj, dict):
                observed_rows.append(obj)
                last_payload = obj
        except Exception:
            continue
    reachable = bool(last_payload.get("dcentrald_reachable"))
    substate = last_payload.get("substate") or (
        (last_payload.get("payload") or {}).get("substate")
        if isinstance(last_payload.get("payload"), dict)
        else None
    )
    expected = args.get("phase") or ""
    observed_substates = {
        row.get("substate") or (
            (row.get("payload") or {}).get("substate")
            if isinstance(row.get("payload"), dict)
            else None
        )
        for row in observed_rows
    }
    if not reachable:
        state = "target_unreachable"
        scope = "target_unreachable"
        ok = False
    elif substate == "error" or "error" in observed_substates:
        state = "boot_phase_error"
        scope = "target_observed"
        ok = False
    elif expected and expected not in observed_substates:
        state = "expected_phase_not_reached"
        scope = "target_observed"
        ok = False
    elif bool(args.get("watch", False)) and not expected and substate != "mining":
        state = "boot_phase_timeout"
        scope = "target_observed"
        ok = False
    else:
        state = "boot_phase_observed"
        scope = "target_observed"
        ok = True
    summary = (
        f"boot-phase @ {target}: substate={substate or 'unknown'}"
        + (f" (expected={expected})" if expected else "")
    )
    rows: list[dict[str, Any]] = []
    for payload in observed_rows:
        row_substate = payload.get("substate") or (
            (payload.get("payload") or {}).get("substate")
            if isinstance(payload.get("payload"), dict)
            else None
        )
        rows.append({
            "ip": target,
            "substate": row_substate,
            "dcentrald_reachable": bool(payload.get("dcentrald_reachable")),
            "expected": expected,
            "proof_ladder_state": state,
            "proof_scope": scope,
            "success": ok,
        })
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=summary,
        rows=rows,
        raw_output=captured,
        device_contact="read",
        targets=[target],
    )


# ---------------------------------------------------------------------------
# Registry export
# ---------------------------------------------------------------------------


ENTRIES: list[ToolEntry] = [
    ToolEntry(_DIAG_BUNDLE_SPEC, _run_diag_bundle),
    ToolEntry(_MONITOR_SPEC, _run_monitor),
    ToolEntry(_SUPPORT_SPEC, _run_support),
    ToolEntry(_BOOT_PHASE_SPEC, _run_boot_phase),
]


__all__ = [
    "ENTRIES",
    "_DIAG_BUNDLE_SPEC",
    "_MONITOR_SPEC",
    "_SUPPORT_SPEC",
    "_BOOT_PHASE_SPEC",
]
