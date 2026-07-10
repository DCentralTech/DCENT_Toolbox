# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""DCENTRAL glowing ASCII banner + boot-sequence animation.

Ported from the dcent_toolbox.html scene file. Mirrors the LOGO[] block,
BOOT_LINES[] array, runBoot() 180ms-per-line cadence, and the
[BOOT]/[OK]/[cyan greetz] color scheme.

The banner runs ONCE per ``dcent`` invocation, only for interactive,
table-formatted runs. Machine-readable output (JSON/CSV), piped stdout,
``--quiet`` / ``NO_COLOR`` / ``DCENT_NO_BANNER``, and pytest sessions are
always silent. Tests opt back in via the ``DCENT_FAST_BOOT=1`` env var,
which skips the sleeps so the animation completes near-instantly.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Iterable, Mapping

from rich.align import Align
from rich.console import Console, Group, RenderableType
from rich.panel import Panel
from rich.text import Text

from dcent_toolbox import __version__

# H10 / audit-11 banner reconcile: the banner used to speak Rich's
# terminal-palette ANSI-16 names ("bright_green"/"yellow"/...) while the
# TUI spoke neon hex — same brand, two different greens 0.3 s apart in
# one `dcent` session. We now route every banner colour through the
# canonical DAC so the boot banner → TUI handoff is chromatically
# continuous, and honour NO_COLOR consistently with the TUI resolver.
try:
    from dcent_toolbox.tui.palette import banner_style as _dac_banner_style
    from dcent_toolbox.tui.palette import resolve_mode as _dac_resolve_mode
except Exception:  # noqa: BLE001 — banner must never hard-depend on the TUI
    _dac_banner_style = None  # type: ignore[assignment]
    _dac_resolve_mode = None  # type: ignore[assignment]


def _banner_palette_mode(
    console: "Console | None" = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve the banner colour mode (truecolor / ansi16 / mono).

    Keyed off the SAME :func:`palette.resolve_mode` the TUI uses so the
    CLI banner and the alt-screen TUI never disagree about colour.
    Falls back to ``truecolor`` if the palette module is unavailable
    (the banner must keep working even if the optional TUI surface
    isn't importable).
    """
    if _dac_resolve_mode is None:
        return "truecolor"
    env = env if env is not None else os.environ
    cs = None
    if console is not None:
        try:
            cs = console.color_system  # "truecolor" / "standard" / "256" / None
        except Exception:  # noqa: BLE001
            cs = None
    try:
        return _dac_resolve_mode(env, color_system=cs)
    except Exception:  # noqa: BLE001
        return "truecolor"


def _style(rich_name: str, mode: str) -> str:
    """Map a Rich style string onto the canonical DAC for *mode*.

    Identity-passthrough if the palette module is missing so the banner
    degrades to its historical behaviour rather than breaking.
    """
    if _dac_banner_style is None:
        return rich_name
    try:
        return _dac_banner_style(rich_name, mode)
    except Exception:  # noqa: BLE001
        return rich_name


# ----------------------------------------------------------------------
# Logo + boot script (verbatim from HTML scene, retagged for terminal)
# ----------------------------------------------------------------------

LOGO_LINES: tuple[str, ...] = (
    "██████╗  ██████╗███████╗███╗   ██╗████████╗██████╗  █████╗ ██╗     ",
    "██╔══██╗██╔════╝██╔════╝████╗  ██║╚══██╔══╝██╔══██╗██╔══██╗██║     ",
    "██║  ██║██║     █████╗  ██╔██╗ ██║   ██║   ██████╔╝███████║██║     ",
    "██║  ██║██║     ██╔══╝  ██║╚██╗██║   ██║   ██╔══██╗██╔══██║██║     ",
    "██████╔╝╚██████╗███████╗██║ ╚████║   ██║   ██║  ██║██║  ██║███████╗",
    "╚═════╝  ╚═════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝",
)


# Tag taxonomy from HTML: amber [BOOT], green [ OK ], cyan greetz line.
BOOT_LINES: tuple[tuple[str, str], ...] = (
    ("BOOT",   "DCENT_TOOLBOX v" + __version__ + " - DCENTRAL RELEASE GROUP"),
    ("BOOT",   "loading kernel modules..."),
    ("OK",     "bitcoin-core      v25.1"),
    ("OK",     "stratum-client    v2.7"),
    ("OK",     "gpu-driver        nvidia-550.78"),
    ("OK",     "asic-bridge       v0.3.2"),
    ("OK",     "wallet-daemon     bc1q...own-your-keys...HODL"),
    ("OK",     "tor-router        3 hops"),
    ("BOOT",   "probing devices..."),
    ("OK",     "4 ASIC devices detected"),
    ("OK",     "cgminer integration ready"),
    ("BOOT",   "connecting stratum+tcp://btc.pool.dcentral:3333"),
    ("OK",     "pool latency 23ms · diff=16.42T"),
    ("GREETZ", "Greetings to all the Open Source Miners of the world."),
    ("BOOT",   "launching TUI..."),
)


# Subcommands where JSON/CSV explicitly forbid banner output. Any other
# subcommand still gets the banner during interactive table mode.
_MACHINE_READABLE_SUPPRESS = frozenset({"scan", "detect", "info", "pools", "config"})


# Wave-4 audit MED-3: subcommands that take over stdout / the alt-screen
# at runtime, so the boot animation MUST NOT print first (it would
# either flash and get wiped, or leak into log capture). These suppress
# unconditionally regardless of output format.
_TAKEOVER_STDOUT = frozenset({
    "stats",         # live hashrate / efficiency display
    "monitor",       # long-running monitor view
    "creature",      # interactive ASCII pet animation
    "achievements",  # animated achievements gallery
    "autotune",      # interactive tuning curses-style
})

# Subcommands that take over stdout only when a watch / wait flag is
# present. Mapping subcommand → list of arg attribute names that, when
# truthy, activate takeover mode.
_TAKEOVER_FLAGS: dict[str, tuple[str, ...]] = {
    "fleet": ("watch",),
    "ota": ("wait",),
}


# Idempotency guard — banner.show() must be a no-op on second call.
_shown: bool = False


# ----------------------------------------------------------------------
# Renderables
# ----------------------------------------------------------------------

def glow_banner(mode: str = "truecolor") -> RenderableType:
    """Return a rich renderable showing the glowing DCENTRAL logo.

    True CSS box-shadow glow isn't possible in a terminal, but bold +
    the canonical DAC green inside a double-line border is the closest
    analog rich can produce across Windows Terminal, VS Code, and plain
    cmd.exe. A dim subtitle echoes the HTML release-group line.

    ``mode`` (truecolor / ansi16 / mono) routes every colour through
    the canonical DAC so the banner green is the *exact same* green the
    TUI uses (closes the audit-11 "two greens 0.3 s apart" split), and
    ``mono`` (NO_COLOR) drops colour entirely while keeping the bold
    weight so the logo still reads.
    """
    logo = Text(
        "\n".join(LOGO_LINES),
        style=_style("bold bright_green", mode),
        justify="center",
    )

    subtitle = Text(
        "DCENTRAL RELEASE GROUP · v" + __version__ + " · Bitcoin Mining Hacker Toolbox",
        style=_style("dim bright_green", mode),
        justify="center",
    )

    body = Group(Align.center(logo), Text(""), Align.center(subtitle))

    return Panel(
        body,
        box=__double_box(),
        border_style=_style("bright_green", mode),
        padding=(1, 2),
    )


def __double_box():
    """Lazy import so module load stays cheap."""
    from rich import box as _box
    return _box.DOUBLE


def _format_boot_line(tag: str, text: str, mode: str = "truecolor") -> Text:
    """Render one boot line with tag-appropriate rich markup.

    Tags map to the canonical DAC (was the HTML/terminal-palette
    scheme; now DAC-sourced so it matches the TUI exactly):
      BOOT   → $dcent-amber
      OK     → $dcent-green
      GREETZ → $dcent-cyan greetz, $dcent-magenta arrows

    ``mode`` routes through the DAC; ``mono`` (NO_COLOR) keeps the bold
    weights so [ OK ] / [BOOT] still read as distinct without colour.
    """
    if tag == "GREETZ":
        line = Text()
        line.append("  >>> ", style=_style("magenta", mode))
        line.append(text, style=_style("bright_cyan", mode))
        line.append(" <<<", style=_style("magenta", mode))
        return line

    if tag == "OK":
        bracket_style = _style("bold bright_green", mode)
        label = "[ OK ]"
    else:  # "BOOT"
        bracket_style = _style("bold yellow", mode)
        label = "[BOOT]"

    line = Text()
    line.append(label, style=bracket_style)
    line.append(" ")
    line.append(text, style=_style("bright_white", mode))
    return line


def boot_sequence(
    console: Console,
    delay: float = 0.18,
    *,
    lines: Iterable[tuple[str, str]] = BOOT_LINES,
    env: Mapping[str, str] | None = None,
    mode: str | None = None,
) -> None:
    """Animate BOOT_LINES at ``delay`` seconds per line.

    Total runtime budget is ~3 s (15 lines × 0.18 s + 0.45 s tail).
    Setting ``DCENT_FAST_BOOT=1`` collapses all sleeps to 0 so tests
    and CI complete instantly.

    ``mode`` is the DAC palette mode; when ``None`` it is resolved from
    the console + env via :func:`_banner_palette_mode` so the boot
    sequence honours ``NO_COLOR`` consistently with the TUI.
    """
    env = env if env is not None else os.environ
    fast = env.get("DCENT_FAST_BOOT") == "1"
    sleep = (lambda _s: None) if fast else time.sleep
    if mode is None:
        mode = _banner_palette_mode(console, env)

    for tag, text in lines:
        console.print(_format_boot_line(tag, text, mode))
        sleep(delay)

    sleep(0.45)


# ----------------------------------------------------------------------
# Suppression logic
# ----------------------------------------------------------------------

def should_show_vibes(
    args: argparse.Namespace | None,
    env: Mapping[str, str] | None = None,
    *,
    stdout=None,
) -> bool:
    """Return True only for interactive, table-mode runs.

    The vibes are suppressed when ANY of these conditions hold:
      • ``--quiet`` is set on the parsed args
      • ``--json`` / ``--csv`` is set (args.output_format != "table")
      • ``NO_COLOR`` env var is set and non-empty
      • ``DCENT_NO_BANNER=1``
      • stdout is not a tty (piped, redirected)
      • Running under pytest
      • Subcommand is in the curated machine-readable list AND format is JSON/CSV
        (the second clause is already implied by the format check above —
        the explicit list is kept for forward-compat with subcommand-level
        format overrides)
    """
    env = env if env is not None else os.environ
    stdout = stdout if stdout is not None else sys.stdout

    if "pytest" in sys.modules:
        return False

    if env.get("DCENT_NO_BANNER") == "1":
        return False

    if env.get("NO_COLOR"):
        return False

    isatty = getattr(stdout, "isatty", None)
    if not callable(isatty) or not isatty():
        return False

    if args is None:
        return True

    if getattr(args, "quiet", False):
        return False

    fmt = getattr(args, "output_format", "table")
    if fmt in ("json", "csv"):
        return False

    cmd = getattr(args, "command", None)
    if cmd in _MACHINE_READABLE_SUPPRESS and fmt in ("json", "csv"):
        return False  # already covered above, kept for clarity

    # The Textual TUI takes over the whole terminal alt-screen; printing
    # a rich boot sequence first would flash for 3 s and then get wiped
    # the instant the alt-screen activates. Skip the vibes for `dcent tui`.
    if cmd == "tui":
        return False

    # Wave-4 audit MED-3: a handful of subcommands also take over
    # stdout / the alt-screen at runtime (live displays, watch loops,
    # animated views). Their banner output would leak into log capture
    # or get wiped the moment the takeover activates.
    if cmd in _TAKEOVER_STDOUT:
        return False
    # `fleet status --watch` / `ota update --wait` only take over when
    # the respective flag is set; without the flag they're regular
    # table-mode commands.
    if cmd in _TAKEOVER_FLAGS:
        for flag in _TAKEOVER_FLAGS[cmd]:
            if getattr(args, flag, False):
                return False

    return True


# ----------------------------------------------------------------------
# Entrypoint
# ----------------------------------------------------------------------

def show(args: argparse.Namespace | None, *, console: Console | None = None) -> None:
    """Show the banner + boot sequence if appropriate. Idempotent.

    When the vibe gates pass (interactive terminal, table mode, no
    NO_COLOR / NO_BANNER / --quiet / piped stdout), prepend the
    D-Central particles brand logo (PARTICLES_LOGO_LARGE) ahead of the
    classic DCENTRAL glow banner. The particles render is static (no
    pulse animation outside the TUI) and uses Rich markup directly.
    """
    global _shown
    if _shown:
        return

    if not should_show_vibes(args):
        # Mark shown anyway so a later call (e.g., re-entrant dispatch)
        # can't sneak the banner in.
        _shown = True
        return

    console = console if console is not None else Console()
    _shown = True

    # supremacy/s1-01: D-Central particles brand logo prepended ahead of
    # the classic DCENTRAL glow banner. Imported lazily to keep the
    # banner module cheap for non-vibe code paths and to avoid forcing
    # textual into the banner-only dependency surface.
    try:
        from dcent_toolbox.tui.widgets.particles_logo import (
            PARTICLES_LOGO_LARGE,
        )
    except Exception:  # noqa: BLE001
        PARTICLES_LOGO_LARGE = None  # type: ignore[assignment]

    if PARTICLES_LOGO_LARGE is not None:
        console.print(PARTICLES_LOGO_LARGE)
        console.print()

    # Resolve the DAC palette mode ONCE from the live console's colour
    # system + env, then render the banner + boot sequence in it. This
    # makes the CLI banner green the *exact same* canonical DAC green
    # the TUI uses on the default truecolor path (closes the audit-11
    # banner/TUI chromatic split), and degrades consistently with the
    # TUI resolver on ansi16 / mono terminals.
    mode = _banner_palette_mode(console)
    console.print(glow_banner(mode))
    console.print()
    boot_sequence(console, mode=mode)


def _reset_for_tests() -> None:
    """Test-only hook: clear the idempotency flag between cases."""
    global _shown
    _shown = False
