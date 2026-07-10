# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exit cracktro card — a parting demoscene farewell.

Phase 1 demoscene audit, task D1: every self-respecting cracktro signs
off with a static parting card. :func:`render_exit_card` returns the
card as a string; :func:`should_show_exit_card` mirrors
:func:`dcent_toolbox.cli.banner.should_show_vibes` so the card only
shows on the same interactive-terminal paths the entry banner does.

This module is intentionally pure:
  * No I/O at import time.
  * No audio, no FX, no Textual widgets, no Rich rendering side-effects.
  * No top-of-module dependency on :mod:`dcent_toolbox.cli.banner`
    (avoid an import cycle — banner.py imports widgets lazily too).

The orchestrator wires this into ``cli/app.py`` (CLI epilog) and
``tui/app.py`` (``action_quit``) in a later phase. Until then the
module just ships as a self-contained renderer.
"""

from __future__ import annotations

from typing import Optional

__all__ = ["render_exit_card", "should_show_exit_card"]


# Card geometry — fixed-width box, 65 visual columns inside the borders.
# Tweaking the template? Re-balance the spacing so every row's trailing
# "║" lines up. The literal here is intentionally hand-tuned, not f-string
# computed at runtime, so a code reviewer can eyeball the alignment.
_CARD_TEMPLATE = (
    "╔═══════════════════════════════════════════════════════════════╗\n"
    "║   ░▒▓  DCENT_TOOLBOX  ▓▒░    cracked open by Mining Hackers   ║\n"
    "║                                                               ║\n"
    "║   release  ::  v{version_field}    ░▒░    {sha_field}   ║\n"
    "║   group    ::  D-CENTRAL RELEASE GROUP                        ║\n"
    "║   greetz   ::  every pleb running a node                      ║\n"
    "║                                                               ║\n"
    "║   ··· keep mining · stay decentralized · own your keys ···    ║\n"
    "║   ░▒▓ until next session, brother — 73 ▓▒░                    ║\n"
    "╚═══════════════════════════════════════════════════════════════╝"
)

# Field widths chosen so the populated row reads cleanly without
# overflowing the 65-column inner width. Long versions / SHAs are
# truncated rather than wrapped — a cracktro card never line-wraps.
_VERSION_FIELD_WIDTH = 10
_SHA_FIELD_WIDTH = 7


def _fit(value: str, width: int) -> str:
    """Left-justify *value* to *width* chars, truncating if too long."""
    if len(value) > width:
        return value[:width]
    return value.ljust(width)


def render_exit_card(version: str, short_sha: Optional[str] = None) -> str:
    """Return the cracktro exit card as a single multi-line string.

    The card is a fixed-width unicode box. Pass the package version
    (without the leading ``v``) and optionally a 7-char git short SHA.
    When *short_sha* is missing/empty, the placeholder ``unknown``
    fills the slot instead.

    The function is pure — no console writes, no Textual hooks. Callers
    decide how to render it (``console.print`` from Rich, a Textual
    ``Static`` widget, ``print()`` to stdout, etc.).
    """
    sha = (short_sha or "").strip()
    if not sha:
        sha = "unknown"
    # Cap SHA at 7 chars — that's the canonical git short-SHA width and
    # matches the slot the template carves out. Anything longer would
    # break the alignment.
    if len(sha) > _SHA_FIELD_WIDTH:
        sha = sha[:_SHA_FIELD_WIDTH]

    version_field = _fit(version.strip() or "?", _VERSION_FIELD_WIDTH)
    sha_field = _fit(sha, _SHA_FIELD_WIDTH)

    return _CARD_TEMPLATE.format(
        version_field=version_field,
        sha_field=sha_field,
    )


def should_show_exit_card() -> bool:
    """Return True iff the entry banner would have been shown.

    Mirrors :func:`dcent_toolbox.cli.banner.should_show_vibes`. The
    import is deliberately lazy so this module stays import-cycle-safe
    and cheap to load. Any failure to resolve the predicate degrades to
    ``False`` — better to skip the cracktro than to leak it into
    JSON/CSV output or piped pipelines.
    """
    try:
        from dcent_toolbox.cli.banner import should_show_vibes
    except Exception:  # noqa: BLE001 — defensive: never crash on exit
        return False

    try:
        # ``should_show_vibes`` accepts ``args=None`` and falls back to
        # the env + stdout heuristics, which is exactly what we want at
        # exit time (the original argparse Namespace may already be out
        # of scope).
        return bool(should_show_vibes(None))
    except Exception:  # noqa: BLE001
        return False
