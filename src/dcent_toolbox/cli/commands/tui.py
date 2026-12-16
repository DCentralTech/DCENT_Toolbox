# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""tui command — launch the keygen-aesthetic Textual TUI.

By default this command spins up the **live** data source, but it does
*not* scan the network on launch — the TUI opens with an empty fleet and
you press ``R`` to discover miners (or pass ``--targets`` to load
specific IPs immediately, or ``--auto-scan`` to restore scan-on-launch).
It still drives the panels from real miner data + public Bitcoin network
stats once miners are known. Pass ``--mock`` to fall back to the keygen
demo data source (no network contact).

Flags:

* ``--scan CIDR``                Optional presence-probe CIDR when you press ``R``
  (default: neighbour-first; local /24 only as empty-ARP fallback).
* ``--auto-scan``                Scan the network on launch (old default).
* ``--targets IP[,IP...]``       Poll the given IPs immediately; skips
  CIDR discovery entirely.
* ``--poll-interval SECONDS``    Per-miner poll cadence (default: 15).
* ``--no-net-stats``             Disable mempool.space + CoinGecko feeds.
* ``--no-fx``                    Disable background animations (bounce
  scroller paused + no rainbow-border repaint timer).
* ``--no-audio`` / ``--mute``    Disable the chiptune + all stings. This
  is orthogonal to ``--no-fx`` (FX = visuals, audio = sound) — set both
  for a fully silent, lightweight render.
* ``--mock``                     Use :class:`MockDataSource` (demo mode).
* ``--seed INT``                 Seed RNG for mock mode (testing).
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from rich.console import Console

from dcent_toolbox.tui.sources.live import (
    DEFAULT_CIDR,
    DEFAULT_POLL_INTERVAL_S,
)
from dcent_toolbox.utils.network import local_default_cidr


def _default_scan_cidr() -> str:
    """Resolve the launch-time scan default.

    Autodetects the operator's local /24 from the default-route
    interface (TUI-6) so pressing R actually scans the subnet the fleet
    is on, instead of the hard-coded ``192.168.1.0/24`` that can never
    reach a fleet on (e.g.) ``203.0.113.0/24``. Falls back to the historical
    default when no routable interface is found. Best-effort — never
    raises.
    """
    try:
        return local_default_cidr(fallback=DEFAULT_CIDR)
    except Exception:  # noqa: BLE001
        return DEFAULT_CIDR


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "tui",
        help="Launch the keygen-aesthetic Textual TUI dashboard",
        description=(
            "Launch the DCENT_OS Toolbox TUI — a Textual full-screen "
            "dashboard with the keygen visual aesthetic. The TUI is live "
            "but does NOT scan on launch: it opens with an empty fleet; "
            "press R to discover miners (or pass --targets / --auto-scan). "
            "Once miners are known it fingerprints firmware, polls each "
            "via the appropriate backend, and shows live Bitcoin network "
            "stats from mempool.space + CoinGecko. Pass --mock to run the "
            "offline demo data source instead, or --no-fx for a "
            "lighter-weight render."
        ),
    )
    p.add_argument(
        "--scan",
        default=None,
        help=(
            "Optional CIDR presence-probe fallback when you press R "
            "(or on launch with --auto-scan). Empty = neighbour-first "
            "(ARP/UDP, then a cheap port-80 probe of the auto-detected "
            f"local /24; last-resort fallback {DEFAULT_CIDR})."
        ),
    )
    p.add_argument(
        "--auto-scan",
        action="store_true",
        help=(
            "Scan the network on launch (the old default). Without this, "
            "the TUI starts empty and you press R to discover miners."
        ),
    )
    p.add_argument(
        "--targets",
        default="",
        help=(
            "Comma-separated list of IPs to poll directly. When set, "
            "skips CIDR discovery entirely and loads immediately."
        ),
    )
    p.add_argument(
        "--poll-interval",
        type=float,
        default=DEFAULT_POLL_INTERVAL_S,
        help=(
            "Seconds between per-miner backend polls "
            f"(default: {DEFAULT_POLL_INTERVAL_S})"
        ),
    )
    p.add_argument(
        "--no-net-stats",
        action="store_true",
        help=(
            "Disable public Bitcoin network feeds (mempool.space block "
            "height + difficulty, CoinGecko BTC price). Stats panel "
            "will show — for those values."
        ),
    )
    p.add_argument(
        "--no-fx",
        action="store_true",
        help=(
            "Disable background animations: the bounce-scroller starts "
            "paused (static first frame) and the rainbow-border repaint "
            "timer is not mounted. The banner wave-text shimmer still "
            "runs. The B key has no effect when --no-fx is set. Also "
            "skips the boot splash."
        ),
    )
    p.add_argument(
        "--no-audio",
        "--mute",
        dest="no_audio",
        action="store_true",
        help=(
            "Disable the chiptune soundtrack AND all one-shot stings "
            "(accepted-share drop, boot fanfare, chain-dead alarm, "
            "disconnect). Same mute path as NO_AUDIO / DCENT_NO_AUDIO. "
            "Orthogonal to --no-fx (FX = visuals, audio = sound); set "
            "both for a fully silent lightweight render."
        ),
    )
    intro_group = p.add_mutually_exclusive_group()
    intro_group.add_argument(
        "--intro",
        dest="intro",
        action="store_true",
        default=None,
        help=(
            "Force the 1.5-second boot splash (rolling-cipher LOGO "
            "reveal + system-check fade-in + rainbow welcome line). "
            "Useful for demos or recording — bypasses the tty / "
            "DCENT_FAST_BOOT auto-skip."
        ),
    )
    intro_group.add_argument(
        "--no-intro",
        dest="intro",
        action="store_false",
        default=None,
        help=(
            "Skip the boot splash and jump straight to the main "
            "screen. Implied by --no-fx and DCENT_FAST_BOOT=1."
        ),
    )
    p.add_argument(
        "--mock",
        action="store_true",
        help=(
            "Use the deterministic mock data source (no network "
            "contact). For demos and tests."
        ),
    )
    p.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Seed the mock data RNG for reproducible animations (testing)",
    )
    p.add_argument(
        "--check-classic-release", type=Path, metavar="ZIP",
        help="Check the installed SD wizard and review a signed Classic ZIP offline.",
    )
    p.set_defaults(func=run)


def _check_classic_release(release: Path, output_format: str) -> int:
    try:
        from dcent_toolbox.tui.app import check_classic_release

        report = asyncio.run(check_classic_release(release))
    except (ImportError, OSError, RuntimeError, ValueError) as error:
        report = {"state": "classic_wizard_check_refused", "reason": str(error),
                  "release_authentication_verified": False, "device_contact": "none"}
        status = 2
    else:
        status = 0
    if output_format == "json":
        print(json.dumps(report))
    elif status:
        print(report["reason"])
    else:
        print(f"Classic SD wizard verified release {report['version']} ({report['image_sha256']}).")
    return status


def run(args: argparse.Namespace) -> int | None:
    if (release := getattr(args, "check_classic_release", None)) is not None:
        return _check_classic_release(release, getattr(args, "output_format", "table"))

    console = Console()
    try:
        # Local import so importing the CLI never forces textual on users
        # who don't need the TUI.
        from dcent_toolbox.tui.app import run as run_app
    except ImportError as e:
        console.print(
            "[red]Textual is not installed.[/red] "
            "Run [bold]pip install 'dcent-toolbox[tui]'[/bold] "
            f"or [bold]pip install textual>=0.60[/bold]. ({e})"
        )
        return

    # --no-audio / --mute: latch the process-wide mute BEFORE the TUI
    # app constructs its ChiptunePlayer. This converges the CLI flag
    # onto the exact same gate the NO_AUDIO / DCENT_NO_AUDIO env vars
    # use (_audio_available() and the module-level trigger_sting both
    # honour _PROCESS_MUTED). Orthogonal to --no-fx.
    if getattr(args, "no_audio", False):
        try:
            from dcent_toolbox.audio.player import set_process_muted

            set_process_muted(True)
        except Exception:  # noqa: BLE001 — audio is optional; never fail launch
            pass

    use_mock = getattr(args, "mock", False)
    seed = getattr(args, "seed", None)
    # Empty / omitted ``--scan`` is neighbour-first. An explicit CIDR is
    # only a presence-probe fallback after ARP is empty.
    scan_range = getattr(args, "scan", None) or ""
    targets_csv = getattr(args, "targets", "") or ""
    targets = tuple(
        t.strip() for t in targets_csv.split(",") if t.strip()
    )
    poll_interval = float(getattr(args, "poll_interval", DEFAULT_POLL_INTERVAL_S))
    enable_net_stats = not getattr(args, "no_net_stats", False)
    auto_scan = getattr(args, "auto_scan", False)
    enable_fx = not getattr(args, "no_fx", False)
    # ``--intro`` / ``--no-intro`` → True / False / None (auto).
    show_splash = getattr(args, "intro", None)

    run_app(
        use_mock=use_mock,
        seed=seed,
        scan_range=scan_range,
        targets=targets,
        poll_interval_s=poll_interval,
        enable_net_stats=enable_net_stats,
        auto_scan=auto_scan,
        enable_fx=enable_fx,
        show_splash=show_splash,
    )
