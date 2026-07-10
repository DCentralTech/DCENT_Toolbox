# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent nfo`` — print the DCENTRAL release-group .nfo file.

The single most legible keygen-scene artifact (after the running tool
itself) is the **NFO file**: 80-column ANSI/ASCII art with a group tag,
``INSTALL NOTES``, ``GREETS``, and ``JOIN US``. Every scene release
shipped with one; operators who recognise the aesthetic look for it.

This command is **local-only** — it never contacts a miner, never takes
a target, never opens a socket. It just locates ``dcent.nfo`` and prints
it. When stdout is a colour-capable tty it renders the shade-block
borders in neon green; under ``NO_COLOR`` / a pipe / non-tty it prints
the raw ASCII (the art is fully legible without colour by design).

Examples
--------
    dcent nfo                  # ANSI-coloured to a tty, plain when piped
    dcent nfo --no-color       # force plain ASCII
    dcent nfo | less           # auto-plain (non-tty)
    NO_COLOR=1 dcent nfo       # auto-plain (NO_COLOR honoured)
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# NFO resolution.
#
# `dcent.nfo` lives at the dcent-toolbox PROJECT ROOT (a scene artifact,
# deliberately outside the importable `src/` package so it sits next to
# README.md / CAPABILITIES.md the way a real release's .nfo sits next to the
# binary). For a source checkout that path is reachable by walking up
# from this file. For a pip-installed wheel the project root is gone, so
# we fall back to an embedded copy that is kept byte-identical by a test.
# ---------------------------------------------------------------------------

# This module is at  src/dcent_toolbox/cli/commands/nfo.py
# The project root is  parents[4]  ( commands -> cli -> dcent_toolbox ->
# src -> <project root> ).
_THIS = Path(__file__).resolve()


def _candidate_nfo_paths() -> list[Path]:
    """Return the ordered list of places ``dcent.nfo`` may live.

    Source checkout: <repo>/dcent.nfo.
    Editable install / cwd run: also try ``./dcent.nfo``.
    """
    out: list[Path] = []
    try:
        out.append(_THIS.parents[4] / "dcent.nfo")
    except IndexError:  # pragma: no cover - extremely shallow path
        pass
    # cwd fallback (e.g. `python -m dcent_toolbox` from the project root).
    out.append(Path.cwd() / "dcent.nfo")
    return out


def load_nfo_text() -> str:
    """Return the .nfo body as a single string.

    Prefers the on-disk ``dcent.nfo`` scene artifact; falls back to the
    embedded copy (``_EMBEDDED_NFO``) for installed wheels where the
    project root is not shipped. Never raises — the embedded copy is the
    guaranteed floor.
    """
    for cand in _candidate_nfo_paths():
        try:
            if cand.is_file():
                return cand.read_text(encoding="utf-8")
        except OSError:  # pragma: no cover - unreadable path
            continue
    return _EMBEDDED_NFO


# ---------------------------------------------------------------------------
# Colour decision — mirrors banner.should_show_vibes() semantics without
# importing it (this command has no parsed-args dependency).
# ---------------------------------------------------------------------------


def _should_color(args: argparse.Namespace | None, *, stdout=None, env=None) -> bool:
    """True only for interactive, colour-capable, opt-in runs.

    Suppressed (plain ASCII) when ANY of:
      * ``--no-color`` passed
      * ``NO_COLOR`` env var set and non-empty
      * stdout is not a tty (piped / redirected / CI)
      * running under pytest
    """
    env = env if env is not None else os.environ
    stdout = stdout if stdout is not None else sys.stdout

    if args is not None and getattr(args, "no_color", False):
        return False
    if env.get("NO_COLOR"):
        return False
    if "pytest" in sys.modules:
        return False
    isatty = getattr(stdout, "isatty", None)
    if not callable(isatty) or not isatty():
        return False
    return True


# Lines that are pure shade-block ornament get the neon-green glow; the
# rest prints in the terminal's default fg so the credits stay readable.
_GLOW = "\033[1;38;2;57;255;20m"  # bold neon #39ff14
_RESET = "\033[0m"
_ORNAMENT_CHARS = set("░▒▓█▄▀╶╴─═")


def _colorize(text: str) -> str:
    out: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and all(ch in _ORNAMENT_CHARS or ch == " " for ch in stripped):
            out.append(f"{_GLOW}{line}{_RESET}")
        else:
            out.append(line)
    return "\n".join(out)


# ---------------------------------------------------------------------------
# CLI wiring
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register ``dcent nfo [--no-color]``."""
    p = subparsers.add_parser(
        "nfo",
        help="Print the DCENTRAL release-group .nfo (scene artifact, local-only)",
        description=(
            "Print the DCENTRAL release-group .nfo file — an 80-column "
            "ANSI/ASCII scene artifact with group tag, INSTALL NOTES, and "
            "GREETS. Local-only; never contacts a miner. Auto-plain under "
            "NO_COLOR / when piped."
        ),
    )
    p.add_argument(
        "--no-color",
        dest="no_color",
        action="store_true",
        help="Force plain ASCII output (no ANSI colour).",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    text = load_nfo_text()
    if _should_color(args):
        sys.stdout.write(_colorize(text))
    else:
        sys.stdout.write(text)
    if not text.endswith("\n"):
        sys.stdout.write("\n")


# ---------------------------------------------------------------------------
# Embedded fallback — kept byte-identical to the on-disk dcent.nfo by
# tests/test_nfo.py::test_embedded_matches_on_disk. If you edit
# dcent.nfo, regenerate this constant (the test prints the diff).
# ---------------------------------------------------------------------------

_EMBEDDED_NFO = """
        ▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄
       ░▒▓█  D C E N T R A L   R E L E A S E   G R O U P   ·   2 0 2 6  █▓▒░
        ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀

   ██████╗  ██████╗███████╗███╗   ██╗████████╗     ██████╗  ██████╗ ██╗  ██╗
   ██╔══██╗██╔════╝██╔════╝████╗  ██║╚══██╔══╝     ██╔══██╗██╔═══██╗╚██╗██╔╝
   ██║  ██║██║     █████╗  ██╔██╗ ██║   ██║        ██████╔╝██║   ██║ ╚███╔╝
   ██║  ██║██║     ██╔══╝  ██║╚██╗██║   ██║        ██╔══██╗██║   ██║ ██╔██╗
   ██████╔╝╚██████╗███████╗██║ ╚████║   ██║        ██████╔╝╚██████╔╝██╔╝ ██╗
   ╚═════╝  ╚═════╝╚══════╝╚═╝  ╚═══╝   ╚═╝        ╚═════╝  ╚═════╝ ╚═╝  ╚═╝

    ╶───────────────────────────────────────────────────────────────────────╴
       D C E N T R A L   p r e s e n t s  ::  DCENT_TOOLBOX  ::  KEYGEN / 0
    ╶───────────────────────────────────────────────────────────────────────╴

 ░▒▓ ════════════════════════════════════════════════════════════════════ ▓▒░
 ▓▒░  R E L E A S E   I N F O                                              ░▒▓
 ░▒▓ ════════════════════════════════════════════════════════════════════ ▓▒░

   PRODUCT .... DCENT_TOOLBOX — the 1337 Bitcoin miner hacking toolbox
   SUPPLIER ... D-CENTRAL TECHNOLOGIES — est. 2016 — Bitcoin Mining Hackers
   TYPE ....... OPEN-SOURCE MINER TOOLKIT · 6 ecosystems · 7 control boards
   LICENSE .... GPL-3.0 · MIT · 0% DevFee · NO cloud · NO lock-in
   RELEASED ... 2026 — built on asic-rs · GPL-3.0 · no lock-in

   Plan first. Write only after proof gates. PARTIAL is not PROVEN.

 ░▒▓ ════════════════════════════════════════════════════════════════════ ▓▒░
 ▓▒░  I N S T A L L   N O T E S                                            ░▒▓
 ░▒▓ ════════════════════════════════════════════════════════════════════ ▓▒░

   1. pip install -e .                   ... source install until PyPI is live
   2. dcent doctor 192.168.1.100         ... the canonical first step.
   3. dcent tui --scan 192.168.1.0/24    ... full keygen dashboard. press R.
   4. dcent help getting-started         ... if you have never done this.
   5. dcent nfo                          ... you are reading it. greetz.

   No cloud. No DevFee. No license server. You keep the keys and logs.
   Mount the chiptune: omega.it ships in the package. open it in OpenMPT.

 ░▒▓ ════════════════════════════════════════════════════════════════════ ▓▒░
 ▓▒░  G R O U P   N E W S                                                  ░▒▓
 ░▒▓ ════════════════════════════════════════════════════════════════════ ▓▒░

   5 platforms proven for native DCENT_OS mining:
     am1-s9 (BM1387) -> am2-s17 (BM1398) -> am3-aml S21 (BM1368)
     -> am3-bb S19j Pro (BM1362) -> am2-zynq XIL S19j Pro (BM1362)
   Hardened across multiple review waves: +997 tests, 0 regressions.
   Proof stays honest: PARTIAL is not PROVEN; upload is not mining.

 ░▒▓ ════════════════════════════════════════════════════════════════════ ▓▒░
 ▓▒░  G R E E T S                                                          ░▒▓
 ░▒▓ ════════════════════════════════════════════════════════════════════ ▓▒░

   [ OPEN SOURCE CREWS — MINING ]
     MUJINA · ESP-MINER · ASIC-RS · SKOT · CKPOOL ·
     PUBLIC-POOL · OCEAN · SOLO.CKPOOL.ORG

   [ BITCOIN RE & HACKER FORERUNNERS ]
     THE ZYNQ-IO OPEN-HW CREW · THE BCB100 OPEN-HW DROP · BITAXE / OSMU ·
     NERDMINER · THE SEEDSIGNER + KRUX FOLK · RASPIBLITZ ·
     THE MINING-FIRMWARE RE WAVE 2024-2026 ·
     THE OPEN MINING-KNOWLEDGE KEEPERS

   [ DEMOSCENE — GENRE RESPECT ]
     KEYGEN MUSIC · TRACKER COMPOSERS · ANSI/ASCII ARTISTS ·
     THE CRACKTRO + INTRO CODERS WHO MADE THE AESTHETIC

   [ INSIDE CREW — D-CENTRAL ]
     CODE: KRYPT · VIBES: KRYPT · MUSIC: OMEGA v2 / DCENTRAL ·
     ASCII: KRYPT · RE: THE D-CENTRAL MINING HACKERS · LOKI MOD AUTHOR ·
     THE D-CENTRAL TEAM · EST. 2016 · BITCOIN MINING HACKERS

 ░▒▓ ════════════════════════════════════════════════════════════════════ ▓▒░
 ▓▒░  J O I N   U S                                                        ░▒▓
 ░▒▓ ════════════════════════════════════════════════════════════════════ ▓▒░

   We don't recruit. We open-source. Fork it: https://d-central.tech/
   Run a node. Run a miner. Heat your home with the timechain.

    ╶─── KEEP MINING · STAY DECENTRALIZED · OWN YOUR KEYS ───╴
    ──── the network is decentralized because YOU run a node ────

        ▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄
       ░▒▓█  E O F  ·  D C E N T R A L   R . G .  ·  greetz to all  █▓▒░
        ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
"""
