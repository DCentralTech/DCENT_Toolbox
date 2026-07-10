# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""autotune command — remote autotuner for BitAxe/DCENT_axe devices.

Iterates through frequency steps, measures hashrate/power/temp at each,
and finds the optimal settings for the chosen mode (efficiency, performance,
or balanced).  Displays live Rich progress and a growing results table.
"""

from __future__ import annotations

import argparse
import asyncio
import signal
import sys
import time
from dataclasses import dataclass, field

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from dcent_toolbox.transport.http import http_get_json, http_post


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class StepResult:
    """Metrics recorded at a single frequency step."""
    frequency: int          # MHz
    voltage: int            # mV
    hashrate_ghs: float     # GH/s
    temp: float             # celsius
    power_w: float          # watts
    efficiency_jth: float   # J/TH  (power_w / (hashrate_ghs * 1e-3)) — lower is better
    skipped: bool = False
    skip_reason: str = ""


@dataclass
class AutotuneState:
    """Mutable state shared between the autotuner loop and the renderer."""
    ip: str = ""
    mode: str = "balanced"
    steps: list[int] = field(default_factory=list)
    current_step: int = 0
    current_freq: int = 0
    current_voltage: int = 0
    results: list[StepResult] = field(default_factory=list)
    best_index: int = -1
    phase: str = "idle"       # idle | running | stabilising | done | error | cancelled
    error: str = ""
    original_freq: int = 0
    original_voltage: int = 0
    live_hashrate: float = 0.0
    live_temp: float = 0.0
    live_power: float = 0.0


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def _build_display(state: AutotuneState) -> Table:
    """Build the composite Rich renderable for the Live display."""
    outer = Table.grid(padding=(1, 0))

    # --- header / status ---
    mode_colors = {"efficiency": "green", "performance": "red", "balanced": "cyan"}
    mc = mode_colors.get(state.mode, "white")
    header = Text.assemble(
        ("Autotuner", "bold"),
        " — ",
        (state.mode.upper(), f"bold {mc}"),
        f"  target {state.ip}",
    )
    phase_style = {
        "running": "bold yellow",
        "stabilising": "bold yellow",
        "done": "bold green",
        "error": "bold red",
        "cancelled": "bold yellow",
    }.get(state.phase, "dim")
    status_line = Text.assemble(
        ("Status: ", "bold"),
        (state.phase.upper(), phase_style),
    )

    if state.phase in ("running", "stabilising") and state.steps:
        step_text = (
            f"Step {state.current_step}/{len(state.steps)}  "
            f"Testing {state.current_freq} MHz @ {state.current_voltage} mV"
        )
        status_line.append("  ")
        status_line.append(step_text, style="dim")

    outer.add_row(header)
    outer.add_row(status_line)

    # --- progress bar ---
    if state.steps:
        pct = state.current_step / len(state.steps)
        bar_width = 40
        filled = int(pct * bar_width)
        bar = f"[cyan]{'█' * filled}[/cyan][dim]{'░' * (bar_width - filled)}[/dim]  {state.current_step}/{len(state.steps)}"
        outer.add_row(Text.from_markup(bar))

    # --- live readings ---
    if state.phase in ("running", "stabilising"):
        readings = (
            f"  Hashrate: [bold]{state.live_hashrate:.2f} GH/s[/bold]  "
            f"Temp: [bold]{state.live_temp:.1f} °C[/bold]  "
            f"Power: [bold]{state.live_power:.1f} W[/bold]"
        )
        outer.add_row(Text.from_markup(readings))

    # --- results table ---
    if state.results:
        tbl = Table(show_header=True, title="Results", expand=True)
        tbl.add_column("Freq (MHz)", justify="right", width=11)
        tbl.add_column("Voltage (mV)", justify="right", width=13)
        tbl.add_column("Hashrate (GH/s)", justify="right", width=16)
        tbl.add_column("Temp (°C)", justify="right", width=10)
        tbl.add_column("Power (W)", justify="right", width=10)
        tbl.add_column("Efficiency (J/TH)", justify="right", width=18)

        for i, r in enumerate(state.results):
            style = ""
            if r.skipped:
                style = "dim"
            elif i == state.best_index:
                style = "bold green"

            if r.skipped:
                tbl.add_row(
                    str(r.frequency), str(r.voltage),
                    f"[dim]{r.skip_reason}[/dim]", "", "", "",
                    style=style,
                )
            else:
                tbl.add_row(
                    str(r.frequency), str(r.voltage),
                    f"{r.hashrate_ghs:.2f}",
                    f"{r.temp:.1f}",
                    f"{r.power_w:.1f}",
                    f"{r.efficiency_jth:.1f}",
                    style=style,
                )

        outer.add_row(tbl)

    # --- error ---
    if state.error:
        outer.add_row(Text(f"Error: {state.error}", style="bold red"))

    return outer


# ---------------------------------------------------------------------------
# Best-result selection
# ---------------------------------------------------------------------------

def _select_best(results: list[StepResult], mode: str) -> int:
    """Return index of the best non-skipped result for the given mode."""
    candidates = [(i, r) for i, r in enumerate(results) if not r.skipped and r.hashrate_ghs > 0]
    if not candidates:
        return -1

    if mode == "efficiency":
        # Lowest J/TH
        return min(candidates, key=lambda x: x[1].efficiency_jth)[0]
    elif mode == "performance":
        # Highest hashrate
        return max(candidates, key=lambda x: x[1].hashrate_ghs)[0]
    else:  # balanced — best hashrate-per-watt (GH/s per W)
        return max(candidates, key=lambda x: x[1].hashrate_ghs / max(x[1].power_w, 0.01))[0]


# ---------------------------------------------------------------------------
# Autotuner core
# ---------------------------------------------------------------------------

async def _poll_info(ip: str) -> dict | None:
    """Get current device info from /api/system/info."""
    return await http_get_json(f"http://{ip}/api/system/info", timeout=5.0)


async def _set_frequency(ip: str, freq: int) -> bool:
    """Set ASIC frequency via POST /api/system."""
    resp = await http_post(
        f"http://{ip}/api/system",
        json_data={"frequency": freq},
        timeout=10.0,
    )
    return resp is not None and resp.status_code == 200


async def _set_voltage(ip: str, voltage: int) -> bool:
    """Set core voltage via POST /api/system."""
    resp = await http_post(
        f"http://{ip}/api/system",
        json_data={"coreVoltage": voltage},
        timeout=10.0,
    )
    return resp is not None and resp.status_code == 200


async def _restart_device(ip: str) -> bool:
    """Restart the mining device."""
    resp = await http_post(f"http://{ip}/api/system/restart", timeout=10.0)
    return resp is not None and resp.status_code == 200


async def _wait_device_online(ip: str, timeout: float = 60.0) -> bool:
    """Wait for the device to come back online after a restart."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = await _poll_info(ip)
        if info and info.get("hashRate", 0) > 0:
            return True
        await asyncio.sleep(2)
    return False


async def _run_autotune(
    state: AutotuneState,
    ip: str,
    mode: str,
    max_temp: float,
    voltage: int | None,
    duration: int,
    apply: bool,
    live: Live | None,
    cancelled: asyncio.Event,
) -> None:
    """Execute the autotune sweep."""
    state.phase = "running"

    for step_idx, freq in enumerate(state.steps):
        if cancelled.is_set():
            state.phase = "cancelled"
            return

        state.current_step = step_idx + 1
        state.current_freq = freq
        if live:
            live.update(_build_display(state))

        # Set frequency
        ok = await _set_frequency(ip, freq)
        if not ok:
            state.results.append(StepResult(
                frequency=freq, voltage=state.current_voltage,
                hashrate_ghs=0, temp=0, power_w=0, efficiency_jth=0,
                skipped=True, skip_reason="Failed to set freq",
            ))
            state.best_index = _select_best(state.results, mode)
            if live:
                live.update(_build_display(state))
            continue

        # Wait for stabilisation — the device needs time to adjust
        state.phase = "stabilising"
        if live:
            live.update(_build_display(state))

        # Initial wait for ASIC to stabilise at new frequency
        stabilise_wait = min(duration // 3, 10)
        for _ in range(stabilise_wait):
            if cancelled.is_set():
                state.phase = "cancelled"
                return
            await asyncio.sleep(1)
            info = await _poll_info(ip)
            if info:
                state.live_hashrate = float(info.get("hashRate", 0)) / 1000  # MH/s -> GH/s
                state.live_temp = float(info.get("temp", 0))
                state.live_power = float(info.get("power", 0))
                if live:
                    live.update(_build_display(state))

        # Check temperature before measuring
        if state.live_temp > max_temp:
            state.results.append(StepResult(
                frequency=freq, voltage=state.current_voltage,
                hashrate_ghs=0, temp=state.live_temp, power_w=state.live_power,
                efficiency_jth=0,
                skipped=True, skip_reason=f"Temp {state.live_temp:.0f}°C > {max_temp:.0f}°C limit",
            ))
            state.best_index = _select_best(state.results, mode)
            if live:
                live.update(_build_display(state))
            # Skip all higher frequencies too
            for remaining_freq in state.steps[step_idx + 1:]:
                state.results.append(StepResult(
                    frequency=remaining_freq, voltage=state.current_voltage,
                    hashrate_ghs=0, temp=0, power_w=0, efficiency_jth=0,
                    skipped=True, skip_reason="Skipped (thermal limit reached)",
                ))
            state.current_step = len(state.steps)
            break

        # Measure phase — sample over the remaining duration
        state.phase = "running"
        sample_time = max(duration - stabilise_wait, 5)
        hashrate_samples: list[float] = []
        temp_samples: list[float] = []
        power_samples: list[float] = []

        for _ in range(sample_time // 2):
            if cancelled.is_set():
                state.phase = "cancelled"
                return
            await asyncio.sleep(2)
            info = await _poll_info(ip)
            if info:
                hr = float(info.get("hashRate", 0)) / 1000
                tmp = float(info.get("temp", 0))
                pwr = float(info.get("power", 0))
                state.live_hashrate = hr
                state.live_temp = tmp
                state.live_power = pwr
                if hr > 0:
                    hashrate_samples.append(hr)
                if tmp > 0:
                    temp_samples.append(tmp)
                power_samples.append(pwr)
                if live:
                    live.update(_build_display(state))

                # Abort if temperature exceeds limit during sampling
                if tmp > max_temp:
                    break

        # Compute averages (drop first sample as warm-up)
        if len(hashrate_samples) > 1:
            hashrate_samples = hashrate_samples[1:]
        if len(temp_samples) > 1:
            temp_samples = temp_samples[1:]
        if len(power_samples) > 1:
            power_samples = power_samples[1:]

        avg_hr = sum(hashrate_samples) / len(hashrate_samples) if hashrate_samples else 0
        avg_temp = sum(temp_samples) / len(temp_samples) if temp_samples else 0
        avg_power = sum(power_samples) / len(power_samples) if power_samples else 0

        # J/TH = watts / TH/s = watts / (GH/s * 1e-3)
        eff = (avg_power / (avg_hr * 1e-3)) if avg_hr > 0 else 0

        state.results.append(StepResult(
            frequency=freq,
            voltage=state.current_voltage,
            hashrate_ghs=avg_hr,
            temp=avg_temp,
            power_w=avg_power,
            efficiency_jth=eff,
        ))
        state.best_index = _select_best(state.results, mode)
        if live:
            live.update(_build_display(state))

    # Done
    state.phase = "done"
    if live:
        live.update(_build_display(state))

    # Apply best settings if requested
    if apply and state.best_index >= 0:
        best = state.results[state.best_index]
        await _set_frequency(ip, best.frequency)


async def _restore_original(state: AutotuneState) -> None:
    """Restore original frequency/voltage settings after cancellation."""
    if state.original_freq > 0:
        await _set_frequency(state.ip, state.original_freq)
    if state.original_voltage > 0:
        await _set_voltage(state.ip, state.original_voltage)


# ---------------------------------------------------------------------------
# CLI registration and entry points
# ---------------------------------------------------------------------------

def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "autotune",
        help="Remote autotuner for BitAxe/DCENT_axe — sweep frequencies, find optimal settings",
    )
    p.add_argument("target", help="Target device IP address")
    p.add_argument(
        "--mode", "-m",
        choices=["efficiency", "performance", "balanced"],
        default="balanced",
        help="Tuning mode: efficiency (min J/TH), performance (max hashrate), balanced (default)",
    )
    p.add_argument(
        "--max-temp", type=float, default=65.0,
        help="Maximum temperature target in °C (default: 65)",
    )
    p.add_argument(
        "--min-freq", type=int, default=None,
        help="Minimum frequency to test (MHz)",
    )
    p.add_argument(
        "--max-freq", type=int, default=None,
        help="Maximum frequency to test (MHz)",
    )
    p.add_argument(
        "--voltage", type=int, default=None,
        help="Target core voltage in mV (default: keep current)",
    )
    p.add_argument(
        "--duration", type=int, default=30,
        help="Time per frequency step in seconds (default: 30)",
    )
    p.add_argument(
        "--step", type=int, default=25,
        help="Frequency step size in MHz (default: 25)",
    )
    p.add_argument(
        "--dry-run", action="store_true",
        help="Show what would be tested without starting",
    )
    p.add_argument(
        "--no-watch", action="store_true",
        help="Start autotune and exit immediately (no live display)",
    )
    p.add_argument(
        "--apply", action="store_true",
        help="Automatically apply the best settings when done",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    """Main autotune entry point."""
    console = Console()
    ip = args.target
    mode = args.mode
    max_temp = args.max_temp
    voltage = args.voltage
    duration = args.duration
    freq_step = args.step
    dry_run = args.dry_run
    no_watch = args.no_watch
    apply = getattr(args, "apply", False)
    # --yes/-y is injected by add_global_arg_aliases (cli/common.py), not registered here
    yes = getattr(args, "yes", False)

    # Fetch current device info
    console.print(f"[bold cyan]Connecting to {ip}...[/bold cyan]")

    info = asyncio.run(_poll_info(ip))
    if not info:
        console.print(f"[red]Cannot reach device at {ip} — check IP and ensure HTTP is available[/red]")
        return

    model = info.get("ASICModel", "unknown")
    version = info.get("version", "?")
    hostname = info.get("hostname", "")
    current_freq = int(info.get("frequency", 0))
    current_voltage = int(info.get("coreVoltage", 0))
    current_hr = float(info.get("hashRate", 0)) / 1000
    current_temp = float(info.get("temp", 0))

    console.print(
        f"  Device: [bold]{model}[/bold] ({hostname}) — "
        f"firmware v{version}"
    )
    console.print(
        f"  Current: {current_freq} MHz @ {current_voltage} mV — "
        f"{current_hr:.2f} GH/s, {current_temp:.1f}°C"
    )

    # Determine frequency range
    min_freq = args.min_freq or max(current_freq - 100, 100)
    max_freq = args.max_freq or (current_freq + 100)
    steps = list(range(min_freq, max_freq + 1, freq_step))

    if not steps:
        console.print("[red]No frequency steps to test — check --min-freq and --max-freq[/red]")
        return

    target_voltage = voltage if voltage else current_voltage

    console.print("\n[bold]Autotune Plan[/bold]")
    console.print(f"  Mode:       [bold]{mode}[/bold]")
    console.print(f"  Freq range: {min_freq}–{max_freq} MHz (step {freq_step} MHz)")
    console.print(f"  Steps:      {len(steps)} ({', '.join(str(s) for s in steps)} MHz)")
    console.print(f"  Voltage:    {target_voltage} mV {'(custom)' if voltage else '(current)'}")
    console.print(f"  Max temp:   {max_temp}°C")
    console.print(f"  Duration:   {duration}s per step")
    console.print(f"  Est. time:  ~{len(steps) * duration // 60}m {len(steps) * duration % 60}s")
    if apply:
        console.print("  Apply best: [green]yes[/green]")

    if dry_run:
        console.print("\n[yellow]Dry run — no changes made[/yellow]")
        return

    # Confirmation
    if not yes:
        console.print()
        try:
            confirm = input("Start autotuning? [y/N] ")
        except EOFError:
            confirm = ""  # non-interactive pipe → fail-closed (cancel)
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    # Set voltage if custom
    if voltage:
        console.print(f"\n[dim]Setting voltage to {voltage} mV...[/dim]")
        ok = asyncio.run(_set_voltage(ip, voltage))
        if not ok:
            console.print("[red]Failed to set voltage — aborting[/red]")
            return

    # Build state
    state = AutotuneState(
        ip=ip,
        mode=mode,
        steps=steps,
        current_voltage=target_voltage,
        original_freq=current_freq,
        original_voltage=current_voltage,
    )

    cancelled = asyncio.Event()

    if no_watch:
        # Non-interactive: just run without Live display
        console.print("\n[dim]Running autotune (no-watch mode)...[/dim]\n")
        try:
            asyncio.run(_run_autotune(
                state, ip, mode, max_temp, voltage, duration, apply,
                live=None, cancelled=cancelled,
            ))
        except KeyboardInterrupt:
            console.print("\n[yellow]Interrupted — restoring original settings...[/yellow]")
            asyncio.run(_restore_original(state))
            console.print("[green]Original settings restored[/green]")
            return

        _print_summary(console, state, apply)
        return

    # Interactive: Rich Live display
    console.print()

    try:
        with Live(_build_display(state), console=console, refresh_per_second=1) as live:
            try:
                asyncio.run(_run_autotune(
                    state, ip, mode, max_temp, voltage, duration, apply,
                    live=live, cancelled=cancelled,
                ))
            except KeyboardInterrupt:
                cancelled.set()
                state.phase = "cancelled"
                live.update(_build_display(state))
    except KeyboardInterrupt:
        pass

    if state.phase == "cancelled":
        console.print("\n[yellow]Interrupted — restoring original settings...[/yellow]")
        asyncio.run(_restore_original(state))
        console.print("[green]Original settings restored[/green]")
        return

    _print_summary(console, state, apply)


def _print_summary(console: Console, state: AutotuneState, applied: bool) -> None:
    """Print the final summary after autotuning completes."""
    valid = [r for r in state.results if not r.skipped]
    skipped = [r for r in state.results if r.skipped]

    console.print("\n[bold cyan]Autotune Complete[/bold cyan]")
    console.print(f"  Tested: {len(valid)} steps, skipped: {len(skipped)}")

    if state.best_index >= 0:
        best = state.results[state.best_index]
        console.print(f"\n[bold green]Recommended Settings ({state.mode} mode):[/bold green]")
        console.print(f"  Frequency:  [bold]{best.frequency} MHz[/bold]")
        console.print(f"  Voltage:    [bold]{best.voltage} mV[/bold]")
        console.print(f"  Hashrate:   [bold]{best.hashrate_ghs:.2f} GH/s[/bold]")
        console.print(f"  Power:      [bold]{best.power_w:.1f} W[/bold]")
        console.print(f"  Efficiency: [bold]{best.efficiency_jth:.1f} J/TH[/bold]")
        console.print(f"  Temp:       [bold]{best.temp:.1f}°C[/bold]")

        if applied:
            console.print(f"\n[green]Best settings applied ({best.frequency} MHz)[/green]")
        else:
            console.print(
                f"\n[dim]To apply: dcent autotune {state.ip} "
                f"--min-freq {best.frequency} --max-freq {best.frequency} --apply[/dim]"
            )
            console.print(
                f"[dim]Or manually: dcent config set {state.ip} frequency {best.frequency}[/dim]"
            )
    else:
        console.print("\n[yellow]No valid results — all steps were skipped or failed[/yellow]")

    # Comparison with original
    if state.best_index >= 0 and state.original_freq > 0:
        best = state.results[state.best_index]
        if best.frequency != state.original_freq:
            console.print(
                f"\n[dim]Original was {state.original_freq} MHz. "
                f"Recommended change: {best.frequency - state.original_freq:+d} MHz[/dim]"
            )
