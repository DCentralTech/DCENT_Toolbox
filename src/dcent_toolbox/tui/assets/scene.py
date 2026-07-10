# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Small scene-chrome helpers for the TUI.

These helpers keep the keygen/BBS wording and status badges consistent
without adding timers or terminal-heavy effects.  Callers render the
returned Rich markup from existing refresh paths only.
"""

from __future__ import annotations

from rich.markup import escape

from ..palette import TOKENS

SCENE_LEFT = "░▒▓"
SCENE_RIGHT = "▓▒░"
KEYGEN_SPINNER_FRAMES: tuple[str, ...] = (
    "▏",
    "▎",
    "▍",
    "▌",
    "▋",
    "▊",
    "▉",
    "█",
)

_STATE_TOKEN = {
    "idle": "dcent-dim",
    "running": "dcent-amber",
    "planning": "dcent-amber",
    "executing": "dcent-amber",
    "verifying": "dcent-cyan",
    "completed": "dcent-green",
    "success": "dcent-green",
    "ok": "dcent-green",
    "proven": "dcent-green",
    "partial": "dcent-amber",
    "warn": "dcent-amber",
    "failed": "dcent-red",
    "failure": "dcent-red",
    "error": "dcent-red",
    "unverifiable": "dcent-magenta",
}

_STATE_LABEL = {
    "idle": "IDLE",
    "running": "RUNNING",
    "planning": "PLANNING",
    "executing": "EXECUTING",
    "verifying": "VERIFYING",
    "completed": "DONE",
    "success": "OK",
    "ok": "OK",
    "proven": "PROVEN",
    "partial": "PARTIAL",
    "warn": "WARN",
    "failed": "FAILED",
    "failure": "FAILED",
    "error": "ERROR",
    "unverifiable": "UNVERIFIABLE",
}


def token_hex(token: str) -> str:
    """Return the truecolor value for a named DAC token."""
    try:
        return TOKENS[token].hex
    except KeyError as exc:
        raise KeyError(f"unknown DCENT palette token: {token}") from exc


def scene_markup(
    text: str,
    token: str = "dcent-white",
    *,
    bold: bool = False,
    dim: bool = False,
) -> str:
    """Wrap plain text in Rich markup using a DAC token."""
    attrs: list[str] = []
    if bold:
        attrs.append("bold")
    if dim:
        attrs.append("dim")
    attrs.append(token_hex(token))
    return f"[{' '.join(attrs)}]{escape(text)}[/]"


def scene_header(label: str, token: str = "dcent-amber") -> str:
    """Return a compact ``░▒▓ LABEL ▓▒░`` header."""
    clean = " ".join((label or "").strip().upper().split()) or "DCENT"
    return scene_markup(
        f"{SCENE_LEFT} {clean} {SCENE_RIGHT}",
        token,
        bold=True,
    )


# Rainbow-hue token cycle for `keygen_spinner(..., rainbow=True)`. Reuses
# canonical DAC scene tokens — never raw hex — so palette swaps (NO_COLOR
# / ansi16 / mono) downgrade cleanly. Cycles slowly enough to feel like
# a hue sweep, not a strobe (the gentle-vibe contract).
_RAINBOW_TOKENS: tuple[str, ...] = (
    "dcent-amber",
    "dcent-green",
    "dcent-cyan",
    "dcent-magenta",
)


def keygen_spinner(
    frame: int = 0,
    *,
    label: str = "RUNNING",
    token: str = "dcent-amber",
    rainbow: bool = False,
) -> str:
    """Return a cheap one-cell keygen spinner frame.

    There is no timer here.  Callers pass a frame counter they already
    advance while doing useful work.

    ``rainbow=True`` cycles the colour token across the canonical DAC
    rainbow set per frame (one token every ~2 spinner glyphs, so the
    hue sweep stays gentle). Defaults are unchanged — every existing
    caller's output is byte-identical until they opt in.
    """
    glyph = KEYGEN_SPINNER_FRAMES[frame % len(KEYGEN_SPINNER_FRAMES)]
    if rainbow:
        token = _RAINBOW_TOKENS[
            (frame // 2) % len(_RAINBOW_TOKENS)
        ]
    return scene_markup(f"{glyph} {label.upper()}", token, bold=True)


def state_badge(state: str, *, frame: int = 0) -> str:
    """Return a coloured status badge for common TUI states."""
    key = (state or "idle").strip().lower()
    token = _STATE_TOKEN.get(key, "dcent-white")
    label = _STATE_LABEL.get(key, key.upper() or "STATE")
    if key in {"running", "planning", "executing", "verifying"}:
        return keygen_spinner(frame, label=label, token=token)
    return scene_markup(f"[{label}]", token, bold=token != "dcent-dim",
                        dim=token == "dcent-dim")


def miner_status_badge(mining: bool, *, frame: int = 0) -> str:
    """Return the DEVICES-table mining/idle status badge."""
    if mining:
        glyph = KEYGEN_SPINNER_FRAMES[frame % len(KEYGEN_SPINNER_FRAMES)]
        return scene_markup(f"{glyph} MINING", "dcent-green", bold=True)
    return scene_markup("· IDLE", "dcent-dim", dim=True)


def scene_empty_state(label: str, hint: str | None = None) -> str:
    """Return compact dim BBS copy for an empty panel/list."""
    clean = " ".join((label or "empty").strip().upper().split())
    line = scene_markup(f"··· {clean} ···", "dcent-dim", dim=True)
    if not hint:
        return line
    return f"{line}  {scene_markup('· ' + hint.strip(), 'dcent-dim', dim=True)}"


__all__ = [
    "KEYGEN_SPINNER_FRAMES",
    "SCENE_LEFT",
    "SCENE_RIGHT",
    "keygen_spinner",
    "miner_status_badge",
    "scene_empty_state",
    "scene_header",
    "scene_markup",
    "state_badge",
    "token_hex",
]
