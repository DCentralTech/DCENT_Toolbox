# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""simulate command — stand up a fake miner so the toolbox works with no hardware.

The mission's north star is "connect device, run command, PASS or FAIL". When no
live miner is available (which is almost always, for contributors and CI), this
command boots one in-process: a loopback CGMiner or AxeOS server built from a
catalog-seeded :class:`DeviceProfile`, on a real socket the REAL transport code
connects to.

Two modes:

* ``--self-test`` — start the sim on an ephemeral port, drive the REAL
  transport → shared shape contract read path against it, and print a
  step-by-step PASS/FAIL of wire coherence (identity + the GH/s-vs-MH/s hashrate
  contract that the BitAxe 1000x bug violated). Non-blocking; exits 0 on PASS.
* serve (default) — bind the sim to a known address (127.0.0.1:4028 for CGMiner,
  :80 for AxeOS, falling back to an ephemeral port) and keep it up so a real
  ``dcent info`` / ``dcent detect`` / ``dcent accept`` can be pointed at it.

Local-only: it never contacts a real miner — it IS the (fake) miner, bound to
loopback by default.
"""

# proof-ladder-positive-test: skip — this command runs an offline device
# SIMULATOR; its PASS/FAIL is wire-coherence of a fake device, not a live
# flash/mining/preflight proof, and it emits no proof-ladder envelope.

from __future__ import annotations

import argparse
import asyncio
import json
import time

from rich.console import Console

from dcent_toolbox.simulators import (
    MockAxeOSServer,
    MockBTMinerServer,
    MockCgminerServer,
    build_default_profiles,
    default_profile,
)

_HEALTH_CHOICES = ("healthy", "over-temp", "dead-fan", "zero-hash", "dead")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "simulate",
        help="Run a fake miner (loopback) so the toolbox works with no hardware",
        description=(
            "Stand up a catalog-seeded simulated miner on a real loopback socket "
            "the real transport connects to. Use --self-test for a one-shot "
            "connect→run→PASS/FAIL, or run without it to keep a fake device up "
            "for `dcent info`/`detect`/`accept`. Local-only; contacts no miner."
        ),
    )
    p.add_argument(
        "--target", default="am1-s9",
        help="Board target to simulate (default: am1-s9). See --list-targets.",
    )
    p.add_argument(
        "--health", choices=_HEALTH_CHOICES, default="healthy",
        help="Simulated device health (single-signal degraded variants).",
    )
    p.add_argument("--host", default="127.0.0.1", help="Bind host (default loopback).")
    p.add_argument(
        "--port", type=int, default=0,
        help="Bind port (0 = dialect default 4028/80, then ephemeral fallback).",
    )
    p.add_argument(
        "--self-test", action="store_true",
        help="Run the real read path against the sim, print PASS/FAIL, and exit.",
    )
    p.add_argument(
        "--duration", type=float, default=None,
        help="Serve for N seconds then stop (default: until Ctrl-C).",
    )
    p.add_argument(
        "--list-targets", action="store_true",
        help="List the available simulate targets and exit.",
    )
    p.set_defaults(func=run)


def _is_loopback(host: str) -> bool:
    return host in _LOOPBACK_HOSTS


def _default_port(profile) -> int:
    return 4028 if (profile.speaks_cgminer or profile.speaks_btminer) else 80


def _profile_dialect(profile) -> str:
    if profile.speaks_btminer:
        return "btminer"
    if profile.speaks_axeos:
        return "axeos"
    return "cgminer"


def run(args: argparse.Namespace) -> int:
    console = Console()
    fmt = getattr(args, "output_format", "table")

    if getattr(args, "list_targets", False):
        return _list_targets(fmt)

    try:
        profile = default_profile(args.target)
    except KeyError:
        console.print(
            f"[red]No simulate profile for target '{args.target}'.[/red] "
            "Run `dcent simulate --list-targets`."
        )
        return 1

    if args.health != "healthy":
        profile = profile.degraded(args.health)

    if not _is_loopback(args.host):
        console.print(
            f"[yellow]warning:[/yellow] binding a fake miner to non-loopback "
            f"'{args.host}' — it will look like a real device to other fleet "
            "tools on the LAN."
        )

    if args.self_test:
        return _self_test(profile, fmt, console)
    return _serve(profile, args.host, args.port, args.duration, console)


def _list_targets(fmt: str) -> int:
    rows = []
    for p in build_default_profiles():
        rows.append({
            "target": p.board_target, "model": p.model,
            "dialect": _profile_dialect(p),
            "asic": p.asic,
        })
    if fmt == "json":
        print(json.dumps({"targets": rows}, indent=2))
    else:
        console = Console()
        console.print("[bold]Available simulate targets:[/bold]")
        for r in rows:
            console.print(
                f"  [cyan]{r['target']}[/cyan] — {r['model']} "
                f"([dim]{r['dialect']}, {r['asic']}[/dim])"
            )
    return 0


# ── self-test (connect → run → PASS/FAIL) ───────────────────────────────────
def _self_test(profile, fmt: str, console: Console) -> int:
    if profile.speaks_cgminer:
        checks = asyncio.run(_cgminer_self_test(profile))
    elif profile.speaks_btminer:
        checks = asyncio.run(_btminer_self_test(profile))
    elif profile.speaks_axeos:
        checks = _axeos_self_test(profile)
    else:
        checks = [("reachable", False, "profile speaks no transport (dead)")]

    ok = all(c[1] for c in checks)
    if fmt == "json":
        print(json.dumps({
            "target": profile.board_target,
            "model": profile.model,
            "health": profile.key.split("-")[-1] if "-" in profile.key else "healthy",
            "verdict": "PASS" if ok else "FAIL",
            "checks": [{"name": n, "ok": o, "detail": d} for n, o, d in checks],
        }, indent=2))
    else:
        console.print(
            f"[bold]Wire self-test[/bold] — {profile.model} "
            f"([cyan]{profile.board_target}[/cyan], {profile.key})"
        )
        for name, passed, detail in checks:
            mark = "[green]✓[/green]" if passed else "[red]✗[/red]"
            console.print(f"  {mark} {name}: {detail}")
        verdict = "[green]PASS[/green]" if ok else "[red]FAIL[/red]"
        console.print(f"\n  Verdict: {verdict}")
        console.print(
            "[dim]Wire coherence only (identity + hashrate unit contract); "
            "health scoring is `dcent accept`.[/dim]"
        )
    return 0 if ok else 1


async def _cgminer_self_test(profile):
    from dcent_toolbox.backends._cgminer_shape import (
        boards_from_devs, first_block, summary_hashrate_ghs,
    )
    from dcent_toolbox.transport.cgminer_api import get_devs, get_summary, get_version

    checks = []
    async with MockCgminerServer(profile) as srv:
        summary = await get_summary(srv.host, port=srv.port)
        sblock = first_block(summary, "SUMMARY") if isinstance(summary, dict) else {}
        checks.append((
            "summary-reachable", bool(sblock), f"{srv.host}:{srv.port} over real transport",
        ))

        version = await get_version(srv.host, port=srv.port)
        vblock = first_block(version, "VERSION") if isinstance(version, dict) else {}
        if profile.avalon_hwtype:
            expected_identity = {
                "PROD": profile.cgminer_prod, "MODEL": profile.avalon_model,
                "HWTYPE": profile.avalon_hwtype, "SWTYPE": profile.avalon_swtype,
            }
        else:
            expected_identity = {"Type": profile.cgminer_type}
        reported_identity = {key: vblock.get(key) for key in expected_identity}
        checks.append((
            "identity-coherent", reported_identity == expected_identity,
            f"CGMiner {reported_identity!r} (expected {expected_identity!r})",
        ))

        ghs = summary_hashrate_ghs(sblock)
        hr_ok = abs(ghs - profile.hashrate_ghs) < 1.0
        checks.append((
            "hashrate-ghs-contract", hr_ok,
            f"read {ghs:.1f} GH/s (expected {profile.hashrate_ghs:.1f})",
        ))

        boards = boards_from_devs(await get_devs(srv.host, port=srv.port))
        count_ok = len(boards) == profile.board_count
        checks.append((
            "board-count", count_ok,
            f"{len(boards)} boards (expected {profile.board_count})",
        ))
        if boards and profile.hashrate_ghs > 0:
            total = sum(b["hashrate_ghs"] for b in boards)
            sum_ok = abs(total - profile.hashrate_ghs) < max(1.0, float(profile.board_count))
            checks.append((
                "boards-sum-to-device", sum_ok, f"Σboards={total:.1f} GH/s",
            ))
    return checks


async def _btminer_command(host: str, port: int, cmd: str) -> dict:
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(json.dumps({"cmd": cmd}).encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(65536), timeout=5.0)
        text = data.decode("utf-8", errors="replace").rstrip("\x00").strip()
        return json.loads(text) if text else {}
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def _btminer_self_test(profile):
    from dcent_toolbox.backends.whatsminer import WhatsMinerBackend

    checks = []
    async with MockBTMinerServer(profile) as srv:
        summary = await _btminer_command(srv.host, srv.port, "summary")
        msg = summary.get("Msg") if isinstance(summary, dict) else None
        checks.append((
            "summary-reachable", isinstance(msg, dict),
            f"{srv.host}:{srv.port} over BTMiner read shape",
        ))

        version = await _btminer_command(srv.host, srv.port, "get_version")
        vmsg = version.get("Msg") if isinstance(version, dict) else None
        model = vmsg.get("miner_type") if isinstance(vmsg, dict) else None
        model_ok = model == profile.model
        checks.append((
            "identity-coherent", model_ok,
            f"BTMiner miner_type={model!r} (expected {profile.model!r})",
        ))

        ghs = WhatsMinerBackend._summary_hashrate_ghs(msg if isinstance(msg, dict) else {})
        hr_ok = abs(ghs - profile.hashrate_ghs) < 1.0
        checks.append((
            "hashrate-ghs-contract", hr_ok,
            f"read {ghs:.1f} GH/s (expected {profile.hashrate_ghs:.1f})",
        ))

        devs = await _btminer_command(srv.host, srv.port, "devdetails")
        dev_msg = devs.get("Msg") if isinstance(devs, dict) else None
        count = len(dev_msg) if isinstance(dev_msg, list) else 0
        checks.append((
            "board-count", count == profile.board_count,
            f"{count} boards (expected {profile.board_count})",
        ))

        denied = await _btminer_command(srv.host, srv.port, "reboot")
        denied_ok = denied.get("STATUS") == "E"
        checks.append((
            "readonly-write-denied", denied_ok,
            str(denied.get("Msg", "")),
        ))
    return checks


def _axeos_self_test(profile):
    import httpx

    checks = []
    with MockAxeOSServer(profile) as srv:
        with httpx.Client(timeout=5.0) as client:
            try:
                info = client.get(f"{srv.base_url}/api/system/info").json()
            except Exception as exc:  # pragma: no cover - defensive
                return [("info-reachable", False, f"error: {exc}")]
            model_ok = info.get("model") == profile.model
            checks.append((
                "identity-coherent", model_ok, f"model={info.get('model')!r}",
            ))
            hr = 0.0
            try:
                hr = float(info.get("hashRate", 0) or 0)
            except (TypeError, ValueError):
                pass
            hr_ok = abs(hr - profile.hashrate_ghs) < 1.0
            checks.append((
                "hashrate-ghs-contract", hr_ok,
                f"read {hr:.1f} GH/s (expected {profile.hashrate_ghs:.1f})",
            ))
            root = client.get(f"{srv.base_url}/").text
            checks.append((
                "axeos-fingerprint-marker", "axeos" in root.lower(),
                "root page carries the 'AxeOS' marker the detector reads",
            ))
    return checks


# ── serve (keep a fake device up for real dcent commands) ───────────────────
def _serve(profile, host: str, port: int, duration, console: Console) -> int:
    if not (profile.speaks_cgminer or profile.speaks_btminer or profile.speaks_axeos):
        console.print("[red]This profile speaks no transport (dead); nothing to serve.[/red]")
        return 1
    want_port = port if port else _default_port(profile)
    if profile.speaks_cgminer:
        try:
            return asyncio.run(_serve_cgminer(profile, host, want_port, duration, console))
        except KeyboardInterrupt:
            console.print("\n[dim]stopped.[/dim]")
            return 0
    if profile.speaks_btminer:
        try:
            return asyncio.run(_serve_btminer(profile, host, want_port, duration, console))
        except KeyboardInterrupt:
            console.print("\n[dim]stopped.[/dim]")
            return 0
    return _serve_axeos(profile, host, want_port, duration, console)


async def _serve_cgminer(profile, host, want_port, duration, console) -> int:
    srv = MockCgminerServer(profile, host=host, port=want_port)
    try:
        await srv.start()
    except OSError as exc:
        console.print(f"[yellow]port {want_port} unavailable ({exc}); using an ephemeral port[/yellow]")
        srv = MockCgminerServer(profile, host=host, port=0)
        await srv.start()
    _print_serve_banner(console, profile, "CGMiner", f"{srv.host}:{srv.port}", srv.port == 4028)
    try:
        if duration:
            await asyncio.sleep(duration)
        else:
            while True:
                await asyncio.sleep(3600)
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        await srv.stop()
    return 0


async def _serve_btminer(profile, host, want_port, duration, console) -> int:
    srv = MockBTMinerServer(profile, host=host, port=want_port)
    try:
        await srv.start()
    except OSError as exc:
        console.print(f"[yellow]port {want_port} unavailable ({exc}); using an ephemeral port[/yellow]")
        srv = MockBTMinerServer(profile, host=host, port=0)
        await srv.start()
    _print_serve_banner(console, profile, "BTMiner read-only", f"{srv.host}:{srv.port}", srv.port == 4028)
    try:
        if duration:
            await asyncio.sleep(duration)
        else:
            while True:
                await asyncio.sleep(3600)
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        await srv.stop()
    return 0


def _serve_axeos(profile, host, want_port, duration, console) -> int:
    srv = MockAxeOSServer(profile, host=host, port=want_port)
    try:
        srv.start()
    except OSError as exc:
        console.print(f"[yellow]port {want_port} unavailable ({exc}); using an ephemeral port[/yellow]")
        srv = MockAxeOSServer(profile, host=host, port=0)
        srv.start()
    _print_serve_banner(console, profile, "AxeOS HTTP", srv.base_url, srv.port == 80)
    try:
        if duration:
            time.sleep(duration)
        else:
            while True:
                time.sleep(3600)
    except KeyboardInterrupt:
        console.print("\n[dim]stopped.[/dim]")
    finally:
        srv.stop()
    return 0


def _print_serve_banner(console, profile, dialect, addr, standard_port) -> None:
    console.print(
        f"[bold green]Simulating[/bold green] {profile.model} "
        f"([cyan]{profile.board_target}[/cyan] · {profile.key}) — {dialect} on [bold]{addr}[/bold]"
    )
    if standard_port:
        host = addr.split(":")[0].replace("http://", "") if "http" in addr else addr.rsplit(":", 1)[0]
        console.print(f"  Point the toolbox at it:  [cyan]dcent detect {host}[/cyan]  ·  [cyan]dcent accept {host}[/cyan]")
    else:
        console.print("  [dim](non-standard port — a client that lets you set the port is required)[/dim]")
    console.print("  [dim]Ctrl-C to stop.[/dim]")
