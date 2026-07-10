# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""DCENT_TOOLBOX ASCII logo.

Six lines of unicode block-drawing chars (FIGlet "ANSI Shadow" style)
spelling DCENT_TOOLBOX. Width is 109 visual columns; the banner centers it.
``test_tui_app.py::test_logo_module_layout`` asserts ``len(LOGO) == 6`` and
all lines equal length — keep that invariant if you re-render.
"""

from __future__ import annotations

LOGO: list[str] = [
    "██████╗  ██████╗███████╗███╗   ██╗████████╗      ████████╗ ██████╗  ██████╗ ██╗     ██████╗  ██████╗ ██╗  ██╗",
    "██╔══██╗██╔════╝██╔════╝████╗  ██║╚══██╔══╝      ╚══██╔══╝██╔═══██╗██╔═══██╗██║     ██╔══██╗██╔═══██╗╚██╗██╔╝",
    "██║  ██║██║     █████╗  ██╔██╗ ██║   ██║            ██║   ██║   ██║██║   ██║██║     ██████╔╝██║   ██║ ╚███╔╝ ",
    "██║  ██║██║     ██╔══╝  ██║╚██╗██║   ██║            ██║   ██║   ██║██║   ██║██║     ██╔══██╗██║   ██║ ██╔██╗ ",
    "██████╔╝╚██████╗███████╗██║ ╚████║   ██║   █████╗   ██║   ╚██████╔╝╚██████╔╝███████╗██████╔╝╚██████╔╝██╔╝ ██╗",
    "╚═════╝  ╚═════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚════╝   ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝╚═════╝  ╚═════╝ ╚═╝  ╚═╝",
]

WAVE_TEXT: str = "░▒▓  B I T C O I N  M I N I N G  H A C K E R  T O O L B O X  ▓▒░"

GREETZ_TEXT: str = (
    "  ░░░ GREETINGS TO PLEB MINERS / HASH GRINDERS / HEATPUNKS / CYPHERPUNKS / BITCOINERS / OPEN SOURCE MINERS ░░░   "
    "·  respect: Mujina / ESP-Miner / Braiins + BraiinsOS / VNish / LuxOS / pyasic  ·   "
    "shoutouts: ckpool · public-pool · ocean · luxor   "
    "·  cracked with love by the D-Central Mining Hackers  ·  Bitcoin Mining Hackers  ·   "
    "·  music: DCENTRAL OMEGA v2  ·  scene: D-Central Mining Hackers  ·   "
    "·  KEEP MINING  ·  STAY DECENTRALIZED  ·  OWN YOUR KEYS  ·   "
    "·  turn that industrial iron into a home space heater  ·   "
    "·  GREETINGS AND 73s to every home miner running stock iron  ·   "
    "·  the network is decentralized because YOU run a node  ·   "
)
# keep alias for test invariants — GREETZ_TEXT must retain both
# "GREETINGS" and "DECENTRALIZED" tokens (test-pinned).

# Phase 1 demoscene audit: split the manifesto out of the scene-greetz ring
# so a future TUI can cycle a clean scene-voice ring (A) against the
# manifesto ring (B). GREETZ_TEXT above stays the compatibility alias.
GREETZ_RING_A: str = (
    "░░░ GREETZ ░░░  Mujina · ESP-Miner · Braiins · VNish · LuxOS · pyasic · "
    "skot · ckpool · public-pool · ocean · luxor · @SatoshiNakamoto · "
    "every pleb running a node  ░░░"
)
GREETZ_RING_B: str = (
    "··· KEEP MINING · STAY DECENTRALIZED · OWN YOUR KEYS · RUN A NODE · "
    "TURN INDUSTRIAL IRON INTO A HOME SPACE HEATER · "
    "NOT YOUR KEYS NOT YOUR COINS · BITCOIN IS FOR HACKERS ···"
)

# Width of the rolling greetz window (legacy; the BounceScroller is full-width).
GREETZ_WIN: int = 70

# Phase 1 demoscene audit: a single-line sub-credit row beneath the LOGO.
# Static (no animation); LOGO_WITH_SUBCREDIT bolts it onto the existing
# 6-line LOGO with a blank separator so downstream renderers can opt in
# without breaking the byte-identical 6-equal-length-lines LOGO invariant.
LOGO_SUBCREDIT: str = (
    "░▒░ DCENTRAL RELEASE GROUP · 2026 · 0/DAY · BITCOIN OR DEATH ░▒░"
)
LOGO_WITH_SUBCREDIT: str = "\n".join(LOGO) + "\n\n" + LOGO_SUBCREDIT

__all__ = [
    "LOGO",
    "WAVE_TEXT",
    "GREETZ_TEXT",
    "GREETZ_RING_A",
    "GREETZ_RING_B",
    "GREETZ_WIN",
    "LOGO_SUBCREDIT",
    "LOGO_WITH_SUBCREDIT",
]
