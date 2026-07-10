# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""autopilot command — profit-aware auto-tune loop.

Adjusts miner settings every N minutes based on live hashprice and power cost.

Five subcommands:

* ``autopilot start [--config <path>]`` — start the loop (daemon-style).
  Writes a PID file at the config-declared path so ``autopilot stop``
  can signal it.
* ``autopilot stop`` — graceful stop via SIGTERM/SIGINT to the recorded
  PID.
* ``autopilot status`` — current decisions per miner, latest hashprice,
  latest electricity cost.
* ``autopilot dry-run [--config <path>]`` — single tick, no actions,
  just decisions.
* ``autopilot config show / set`` — print the schema (or the current
  config), and mutate flat scalar keys.

The autopilot NEVER flashes firmware. Only tune / fan / pool changes
flow through it. Home-mode safety caps (``voltage_mv <= 14500`` +
``fan_pwm <= 30``) are HARD; profiles that exceed them are skipped
before the profit math runs.

Proof-ladder vocabulary (matches the rest of the toolbox):

* ``dry_run_ready`` — single-tick dry run completed; no miner contact
  (when no miners are configured) OR read-only contact (when miners
  ARE configured). The output is the decision table; no profile change
  was sent.
* ``loop_started`` / ``loop_stopped`` — daemon lifecycle.
* ``loop_status_observed`` — ``status`` returned a snapshot.
* ``config_observed`` / ``config_write_acknowledged`` — config get / set.

D-Central Technologies, 2026.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import os
import signal
import sys
import time
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any, Optional

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.autopilot import (
    AutopilotConfig,
    AutopilotEngine,
    DEFAULT_CONFIG_PATH,
    DEFAULT_DECISION_LOG_PATH,
    DEFAULT_LOOP_INTERVAL_S,
    DEFAULT_PENALTY_KNOB_USD,
    EngineSnapshot,
    HOME_FAN_CAP_PWM,
    HOME_VOLTAGE_CAP_MV,
    HashpriceClient,
    HashpriceSnapshot,
    load_config,
    save_config,
)
from dcent_toolbox.core.autopilot.config import EXAMPLE_CONFIG_TOML


# ---------------------------------------------------------------------------
# Proof-ladder vocabulary
# ---------------------------------------------------------------------------

STATE_DRY_RUN_READY = "dry_run_ready"
STATE_LOOP_STARTED = "loop_started"
STATE_LOOP_STOPPED = "loop_stopped"
STATE_LOOP_STATUS_OBSERVED = "loop_status_observed"
STATE_LOOP_NOT_RUNNING = "loop_not_running"
STATE_CONFIG_OBSERVED = "config_observed"
STATE_CONFIG_WRITE_ACKNOWLEDGED = "config_write_acknowledged"
STATE_CONFIG_MISSING = "config_missing"
STATE_FAILED = "failed"


# ---------------------------------------------------------------------------
# argparse registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "autopilot",
        help="Profit-aware tune/pool loop — adjusts settings every N minutes based on hashprice",
        description=(
            "Profit-aware autopilot. Five subcommands: start / stop / "
            "status / dry-run / config. NEVER flashes firmware. Home-mode "
            f"hard-caps voltage <= {HOME_VOLTAGE_CAP_MV} mV and fan PWM "
            f"<= {HOME_FAN_CAP_PWM}."
        ),
    )
    sub = p.add_subparsers(dest="autopilot_action", required=False)

    # --- start ---
    p_start = sub.add_parser("start", help="Start the 5-min loop")
    p_start.add_argument("--config", "-c", default=None, help="Config path (default ~/.dcent/autopilot.toml)")
    p_start.add_argument(
        "--max-ticks",
        type=int,
        default=None,
        help="Run at most N ticks then exit (smoke-test seam)",
    )
    p_start.add_argument(
        "--dry-run",
        action="store_true",
        help="Plan-only: print the start envelope without launching the loop",
    )
    p_start.set_defaults(func=run_start)

    # --- stop ---
    p_stop = sub.add_parser("stop", help="Stop a running autopilot loop")
    p_stop.add_argument("--config", "-c", default=None, help="Config path")
    p_stop.set_defaults(func=run_stop)

    # --- status ---
    p_status = sub.add_parser("status", help="Show last-tick decisions + hashprice + power price")
    p_status.add_argument("--config", "-c", default=None, help="Config path")
    p_status.set_defaults(func=run_status)

    # --- dry-run ---
    p_dry = sub.add_parser("dry-run", help="Run one tick, no actions")
    p_dry.add_argument("--config", "-c", default=None, help="Config path")
    p_dry.set_defaults(func=run_dry_run)

    # --- config ---
    p_cfg = sub.add_parser("config", help="Show or mutate the autopilot config")
    cfg_sub = p_cfg.add_subparsers(dest="config_action", required=False)

    p_cfg_show = cfg_sub.add_parser("show", help="Print the current config (or the schema if no file exists)")
    p_cfg_show.add_argument("--config", "-c", default=None, help="Config path")
    p_cfg_show.set_defaults(func=run_config_show)

    p_cfg_set = cfg_sub.add_parser("set", help="Set a flat scalar key in the config")
    p_cfg_set.add_argument("key", help="Config key (e.g. power_price_kwh, home_mode, penalty_knob_usd)")
    p_cfg_set.add_argument("value", help="New value")
    p_cfg_set.add_argument("--config", "-c", default=None, help="Config path")
    p_cfg_set.set_defaults(func=run_config_set)

    p_cfg.set_defaults(func=lambda args: p_cfg.print_help())
    p.set_defaults(func=lambda args: p.print_help())


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _fmt(args: argparse.Namespace) -> str:
    return getattr(args, "output_format", "table") or "table"


def _structured(fmt: str) -> bool:
    return fmt in ("json", "csv")


def _emit_envelope(
    *,
    state: str,
    proof_scope: str,
    detail: str,
    extra: Optional[dict[str, Any]] = None,
    fmt: str = "table",
    console: Optional[Console] = None,
    success: bool = True,
) -> None:
    """Emit a uniform envelope across json / csv / table."""
    payload = {
        "autopilot_state": state,
        "proof_ladder_state": state,
        "proof_scope": proof_scope,
        "device_contact": "none",
        "success": success,
        "detail": detail,
    }
    if extra:
        payload.update(extra)
    if fmt == "json":
        print(json.dumps(payload, indent=2, default=_json_default))
        return
    if fmt == "csv":
        # Flat CSV row of top-level scalars only — nested dicts are
        # JSON-encoded.
        flat: dict[str, str] = {}
        for k, v in payload.items():
            if isinstance(v, (dict, list)):
                flat[k] = json.dumps(v, default=_json_default)
            else:
                flat[k] = "" if v is None else str(v)
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat.keys()))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
        return
    c = console or Console()
    color = "green" if success else "red"
    c.print(f"[{color}]{state}[/{color}] - {detail}")


def _json_default(obj: Any) -> Any:
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, Path):
        return str(obj)
    return str(obj)


def _missing_config_envelope(
    config_path: Path, err: Exception, fmt: str, console: Console
) -> None:
    """Emit the canonical missing-config error envelope.

    ``dcent autopilot dry-run --config /dev/null`` MUST hit this branch
    with a helpful message.
    """
    detail = (
        f"autopilot config required at {config_path}. "
        f"Run `dcent autopilot config show` to view the schema, then save "
        f"it to that path (or pass --config <other-path>). Underlying "
        f"error: {err}"
    )
    _emit_envelope(
        state=STATE_CONFIG_MISSING,
        proof_scope="config_not_found",
        detail=detail,
        fmt=fmt,
        console=console,
        success=False,
    )


def _resolve_config_path(args: argparse.Namespace) -> Path:
    path = getattr(args, "config", None)
    if path is None:
        return DEFAULT_CONFIG_PATH
    return Path(os.path.expanduser(str(path)))


def _load_or_emit_missing(
    args: argparse.Namespace, fmt: str, console: Console
) -> Optional[AutopilotConfig]:
    config_path = _resolve_config_path(args)
    try:
        return load_config(config_path)
    except (FileNotFoundError, IsADirectoryError, ValueError, RuntimeError) as e:
        _missing_config_envelope(config_path, e, fmt, console)
        return None


def _hashprice_to_dict(snap: Optional[HashpriceSnapshot]) -> dict[str, Any]:
    if snap is None:
        return {}
    return {
        "usd_per_th_per_day": snap.usd_per_th_per_day,
        "source": snap.source,
        "btc_usd": snap.btc_usd,
        "network_hashrate_phs": snap.network_hashrate_phs,
        "retrieved_at": snap.retrieved_at,
        "error": snap.error,
    }


def _snapshot_to_dict(snap: EngineSnapshot) -> dict[str, Any]:
    return {
        "last_tick_ts": snap.last_tick_ts,
        "hashprice": _hashprice_to_dict(snap.hashprice),
        "power_price_usd_per_kwh": snap.power_price_usd_per_kwh,
        "miners": snap.miners,
        "decisions": [d.to_dict() for d in snap.decisions],
    }


# ---------------------------------------------------------------------------
# autopilot dry-run
# ---------------------------------------------------------------------------


def run_dry_run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = _fmt(args)

    cfg = _load_or_emit_missing(args, fmt, console)
    if cfg is None:
        return

    engine = AutopilotEngine(cfg)
    snapshot = asyncio.run(engine.run_once(apply=False))

    detail = (
        f"single tick complete; no profile change applied "
        f"(hashprice source={snapshot.hashprice.source if snapshot.hashprice else 'none'}, "
        f"power=${snapshot.power_price_usd_per_kwh:.4f}/kWh, "
        f"miners={len(snapshot.miners)})"
    )
    extra = {
        "snapshot": _snapshot_to_dict(snapshot),
        "config_path": str(_resolve_config_path(args)),
        "home_mode": cfg.home_mode,
        "penalty_knob_usd_default": cfg.penalty_knob_usd,
        "loop_interval_s": cfg.loop_interval_s,
    }
    if fmt in ("json", "csv"):
        _emit_envelope(
            state=STATE_DRY_RUN_READY,
            proof_scope="decisions_computed_no_action",
            detail=detail,
            extra=extra,
            fmt=fmt,
            console=console,
            success=True,
        )
        return

    console.print(f"[bold]autopilot dry-run[/bold] — {detail}")
    _render_snapshot_table(console, snapshot, cfg)


# ---------------------------------------------------------------------------
# autopilot status
# ---------------------------------------------------------------------------


def run_status(args: argparse.Namespace) -> None:
    console = Console()
    fmt = _fmt(args)

    cfg = _load_or_emit_missing(args, fmt, console)
    if cfg is None:
        return

    state_path = Path(os.path.expanduser(cfg.state_path))
    pid_path = Path(os.path.expanduser(cfg.pid_path))

    if not state_path.exists():
        _emit_envelope(
            state=STATE_LOOP_NOT_RUNNING,
            proof_scope="state_file_not_found",
            detail=(
                f"no autopilot state at {state_path}. "
                "Run `dcent autopilot dry-run` for an offline tick "
                "or `dcent autopilot start` to launch the daemon."
            ),
            extra={
                "state_path": str(state_path),
                "pid_path": str(pid_path),
            },
            fmt=fmt,
            console=console,
            success=False,
        )
        return

    try:
        payload = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        _emit_envelope(
            state=STATE_FAILED,
            proof_scope="state_file_corrupted",
            detail=f"failed to read state file {state_path}: {e}",
            fmt=fmt,
            console=console,
            success=False,
        )
        return

    pid_running = _read_pid_status(pid_path)
    extra = {
        "state_path": str(state_path),
        "pid_path": str(pid_path),
        "pid_running": pid_running,
        "snapshot": payload,
    }
    detail = (
        f"last tick @ {payload.get('last_tick_ts', 0):.0f}, "
        f"miners={len(payload.get('miners', []))}, "
        f"hashprice_source={(payload.get('hashprice') or {}).get('source', 'unknown')}, "
        f"power=${payload.get('power_price_usd_per_kwh', 0):.4f}/kWh, "
        f"pid_running={pid_running}"
    )
    if fmt in ("json", "csv"):
        _emit_envelope(
            state=STATE_LOOP_STATUS_OBSERVED,
            proof_scope="state_file_observed",
            detail=detail,
            extra=extra,
            fmt=fmt,
            console=console,
            success=True,
        )
        return

    console.print(f"[bold]autopilot status[/bold] — {detail}")
    _render_status_table(console, payload)


def _win_pid_exists(pid: int) -> bool:
    """Return True if *pid* names a live process on Windows.

    Uses OpenProcess(SYNCHRONIZE) via ctypes — no third-party deps.
    ERROR_ACCESS_DENIED (5) means the process exists but we can't open it,
    so we treat that as alive.  Any other failure → process is gone.
    """
    import ctypes
    import ctypes.wintypes

    SYNCHRONIZE = 0x00100000
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    handle = kernel32.OpenProcess(SYNCHRONIZE, False, pid)
    if handle:
        kernel32.CloseHandle(handle)
        return True
    # ERROR_ACCESS_DENIED = 5  → process exists, we just can't open it
    return kernel32.GetLastError() == 5  # noqa: PLR2004


def _read_pid_status(pid_path: Path) -> bool:
    if not pid_path.exists():
        return False
    try:
        pid = int(pid_path.read_text().strip())
    except Exception:
        return False
    if pid <= 0:
        return False
    try:
        if sys.platform.startswith("win"):
            return _win_pid_exists(pid)
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError, OSError):
        return False


# ---------------------------------------------------------------------------
# autopilot start
# ---------------------------------------------------------------------------


def run_start(args: argparse.Namespace) -> None:
    console = Console()
    fmt = _fmt(args)

    cfg = _load_or_emit_missing(args, fmt, console)
    if cfg is None:
        return

    if getattr(args, "dry_run", False):
        _emit_envelope(
            state=STATE_DRY_RUN_READY,
            proof_scope="start_envelope_only",
            detail=(
                f"plan-only; would start the autopilot loop with "
                f"interval={cfg.loop_interval_s}s, home_mode={cfg.home_mode}, "
                f"miners={len(cfg.miners)}. No daemon launched."
            ),
            extra={
                "config_path": str(_resolve_config_path(args)),
                "loop_interval_s": cfg.loop_interval_s,
                "home_mode": cfg.home_mode,
                "miner_count": len(cfg.miners),
            },
            fmt=fmt,
            console=console,
            success=True,
        )
        return

    pid_path = Path(os.path.expanduser(cfg.pid_path))
    if _read_pid_status(pid_path):
        _emit_envelope(
            state=STATE_FAILED,
            proof_scope="pid_already_running",
            detail=(
                f"autopilot already running (pid file at {pid_path}). "
                "Use `dcent autopilot stop` first."
            ),
            extra={"pid_path": str(pid_path)},
            fmt=fmt,
            console=console,
            success=False,
        )
        return

    max_ticks = getattr(args, "max_ticks", None)
    engine = AutopilotEngine(cfg)

    stop_event = asyncio.Event()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def _handle_signal(_signum, _frame):  # noqa: ANN001
        loop.call_soon_threadsafe(stop_event.set)

    # Signal handlers — Windows console only supports SIGINT/SIGBREAK.
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_signal)
        except (ValueError, OSError):
            # Some platforms / threads can't install the handler. Ignore.
            pass

    if not _structured(fmt):
        console.print(
            f"[bold]autopilot start[/bold] — interval={cfg.loop_interval_s}s, "
            f"home_mode={cfg.home_mode}, miners={len(cfg.miners)}"
        )
        console.print("  (Ctrl+C to stop)")

    try:
        ticks = loop.run_until_complete(
            engine.run_forever(stop_event=stop_event, max_ticks=max_ticks)
        )
    finally:
        loop.close()

    _emit_envelope(
        state=STATE_LOOP_STOPPED,
        proof_scope="loop_exited_cleanly",
        detail=f"autopilot loop exited after {ticks} ticks",
        extra={"ticks": ticks},
        fmt=fmt,
        console=console,
        success=True,
    )


# ---------------------------------------------------------------------------
# autopilot stop
# ---------------------------------------------------------------------------


def run_stop(args: argparse.Namespace) -> None:
    console = Console()
    fmt = _fmt(args)

    cfg = _load_or_emit_missing(args, fmt, console)
    if cfg is None:
        return

    pid_path = Path(os.path.expanduser(cfg.pid_path))
    if not pid_path.exists():
        _emit_envelope(
            state=STATE_LOOP_NOT_RUNNING,
            proof_scope="pid_file_not_found",
            detail=f"no pid file at {pid_path}; autopilot is not running",
            extra={"pid_path": str(pid_path)},
            fmt=fmt,
            console=console,
            success=False,
        )
        return

    try:
        pid = int(pid_path.read_text().strip())
    except Exception as e:  # noqa: BLE001
        _emit_envelope(
            state=STATE_FAILED,
            proof_scope="pid_file_corrupted",
            detail=f"unreadable pid file {pid_path}: {e}",
            fmt=fmt,
            console=console,
            success=False,
        )
        return

    try:
        if sys.platform.startswith("win"):
            # Windows: SIGTERM unsupported; use CTRL_BREAK_EVENT if
            # available, otherwise fall back to SIGINT.
            sig = getattr(signal, "CTRL_BREAK_EVENT", signal.SIGINT)
            os.kill(pid, sig)
        else:
            os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        try:
            pid_path.unlink()
        except OSError:
            pass
        _emit_envelope(
            state=STATE_LOOP_NOT_RUNNING,
            proof_scope="pid_stale",
            detail=f"pid {pid} not found; cleaned stale pid file",
            extra={"pid": pid},
            fmt=fmt,
            console=console,
            success=False,
        )
        return
    except (PermissionError, OSError) as e:
        _emit_envelope(
            state=STATE_FAILED,
            proof_scope="signal_failed",
            detail=f"failed to signal pid {pid}: {e}",
            extra={"pid": pid},
            fmt=fmt,
            console=console,
            success=False,
        )
        return

    _emit_envelope(
        state=STATE_LOOP_STOPPED,
        proof_scope="stop_signal_sent",
        detail=f"sent stop signal to pid {pid}",
        extra={"pid": pid},
        fmt=fmt,
        console=console,
        success=True,
    )


# ---------------------------------------------------------------------------
# autopilot config show / set
# ---------------------------------------------------------------------------


def run_config_show(args: argparse.Namespace) -> None:
    console = Console()
    fmt = _fmt(args)
    config_path = _resolve_config_path(args)

    if not config_path.exists():
        # Show the schema as the helpful default.
        detail = (
            f"no autopilot config at {config_path}. "
            "Schema below — save to that path or pass --config <path>."
        )
        if fmt == "json":
            _emit_envelope(
                state=STATE_CONFIG_MISSING,
                proof_scope="schema_only",
                detail=detail,
                extra={"schema": EXAMPLE_CONFIG_TOML, "config_path": str(config_path)},
                fmt=fmt,
                console=console,
                success=False,
            )
            return
        if fmt == "csv":
            _emit_envelope(
                state=STATE_CONFIG_MISSING,
                proof_scope="schema_only",
                detail=detail,
                fmt=fmt,
                console=console,
                success=False,
            )
            return
        console.print(f"[yellow]{detail}[/yellow]")
        console.print()
        # markup=False: TOML array-of-tables headers ([[miners]]) would
        # otherwise be eaten by Rich's BBCode-style markup parser.
        console.print(EXAMPLE_CONFIG_TOML, markup=False)
        return

    cfg = _load_or_emit_missing(args, fmt, console)
    if cfg is None:
        return

    extra = {
        "config_path": str(config_path),
        "config": cfg.to_dict(),
    }
    detail = f"config at {config_path}, miners={len(cfg.miners)}, home_mode={cfg.home_mode}"
    if fmt == "json":
        _emit_envelope(
            state=STATE_CONFIG_OBSERVED,
            proof_scope="config_file_read",
            detail=detail,
            extra=extra,
            fmt=fmt,
            console=console,
            success=True,
        )
        return
    if fmt == "csv":
        _emit_envelope(
            state=STATE_CONFIG_OBSERVED,
            proof_scope="config_file_read",
            detail=detail,
            fmt=fmt,
            console=console,
            success=True,
        )
        return
    console.print(f"[bold]autopilot config[/bold] — {detail}")
    console.print(cfg.to_toml(), markup=False)


_SCALAR_KEYS: dict[str, type] = {
    "power_price_kwh": float,
    "home_mode": bool,
    "loop_interval_s": int,
    "decision_log": str,
    "state_path": str,
    "pid_path": str,
    "penalty_knob_usd": float,
    "currency": str,
}


def _coerce(key: str, value: str) -> Any:
    target = _SCALAR_KEYS[key]
    if target is bool:
        v = value.strip().lower()
        if v in ("1", "true", "yes", "on"):
            return True
        if v in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"cannot parse '{value}' as bool")
    return target(value)


def run_config_set(args: argparse.Namespace) -> None:
    console = Console()
    fmt = _fmt(args)
    config_path = _resolve_config_path(args)
    key: str = args.key
    value: str = args.value

    if key not in _SCALAR_KEYS:
        _emit_envelope(
            state=STATE_FAILED,
            proof_scope="key_not_supported",
            detail=(
                f"key '{key}' is not a flat scalar — "
                f"supported: {', '.join(sorted(_SCALAR_KEYS.keys()))}. "
                "Edit the TOML file directly for table/array entries."
            ),
            fmt=fmt,
            console=console,
            success=False,
        )
        return

    # Load existing config OR start from defaults.
    if config_path.exists():
        try:
            cfg = load_config(config_path)
        except Exception as e:  # noqa: BLE001
            _missing_config_envelope(config_path, e, fmt, console)
            return
    else:
        cfg = AutopilotConfig()

    try:
        coerced = _coerce(key, value)
    except ValueError as e:
        _emit_envelope(
            state=STATE_FAILED,
            proof_scope="value_invalid",
            detail=f"invalid value for {key}: {e}",
            fmt=fmt,
            console=console,
            success=False,
        )
        return

    setattr(cfg, key, coerced)
    saved = save_config(cfg, config_path)
    detail = f"wrote {key}={coerced!r} → {saved}"
    _emit_envelope(
        state=STATE_CONFIG_WRITE_ACKNOWLEDGED,
        proof_scope="config_file_written",
        detail=detail,
        extra={"config_path": str(saved), "key": key, "value": coerced},
        fmt=fmt,
        console=console,
        success=True,
    )


# ---------------------------------------------------------------------------
# Rich rendering (table format only)
# ---------------------------------------------------------------------------


def _render_snapshot_table(
    console: Console, snapshot: EngineSnapshot, cfg: AutopilotConfig
) -> None:
    hp = snapshot.hashprice
    console.print(
        f"  hashprice: [cyan]${hp.usd_per_th_per_day:.4f}/TH/day[/cyan] "
        f"(source={hp.source})"
        if hp
        else "  hashprice: [red]unavailable[/red]"
    )
    console.print(
        f"  power:     [cyan]${snapshot.power_price_usd_per_kwh:.4f}/kWh[/cyan]"
    )

    if not snapshot.decisions:
        console.print("  [yellow]no miners configured; add [[miners]] entries to the config[/yellow]")
        return

    table = Table(show_header=True, title="Autopilot decisions")
    table.add_column("IP", width=16)
    table.add_column("Model")
    table.add_column("Current")
    table.add_column("Chosen")
    table.add_column("ΔUSD/day")
    table.add_column("Knob")
    table.add_column("Reason")
    for d in snapshot.decisions:
        table.add_row(
            d.ip,
            d.model or "-",
            d.current_profile,
            d.chosen_profile,
            f"{d.profit_delta_usd_per_day:+.4f}",
            f"{d.penalty_knob_usd:.4f}",
            d.reason,
        )
    console.print(table)


def _render_status_table(console: Console, payload: dict[str, Any]) -> None:
    hp = payload.get("hashprice") or {}
    if hp.get("usd_per_th_per_day") is not None:
        console.print(
            f"  hashprice: [cyan]${hp['usd_per_th_per_day']:.4f}/TH/day[/cyan] "
            f"(source={hp.get('source', '?')})"
        )
    console.print(
        f"  power:     [cyan]${payload.get('power_price_usd_per_kwh', 0):.4f}/kWh[/cyan]"
    )
    decisions = payload.get("decisions") or []
    if not decisions:
        console.print("  [yellow]no decisions in last tick[/yellow]")
        return
    table = Table(show_header=True, title="Last-tick decisions")
    table.add_column("IP", width=16)
    table.add_column("Current")
    table.add_column("Chosen")
    table.add_column("ΔUSD/day")
    table.add_column("Applied")
    table.add_column("Reason")
    for d in decisions:
        table.add_row(
            str(d.get("ip", "-")),
            str(d.get("current_profile", "-")),
            str(d.get("chosen_profile", "-")),
            f"{float(d.get('profit_delta_usd_per_day', 0)):+.4f}",
            str(d.get("applied", False)),
            str(d.get("reason", "-")),
        )
    console.print(table)
