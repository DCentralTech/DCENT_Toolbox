# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Central error handler — did-you-mean fuzzy matching and next-step hints.

This module is consumed from :mod:`dcent_toolbox.cli.app` and converts
argparse's "invalid choice" / unhandled-exception output into the
operator-friendly, NFO-voice surface the toolbox aims for:

* When the user typos a top-level command (``dcent reover 192.168.1.1``),
  surface a ranked "did you mean" suggestion via :func:`difflib`.
* When a known command finishes in a known proof-ladder failure state
  (or raises an unhandled exception), append a copy-pasteable next-step
  hint to stderr from a small canonical lookup table.

Hard guarantees
---------------
* **No banner, no FX, no color escapes.** Error output is emitted with
  plain ``print(..., file=sys.stderr)`` so machine-readable callers and
  pytest both see deterministic text.
* **No DCENT-banner imports.** This module never imports
  :mod:`dcent_toolbox.cli.banner` so the banner-suppression logic stays
  fully owned by ``cli/app.py``.
* **No eager top-of-module imports of ``tools/*.py``.** Only stdlib +
  in-package imports. Keeps the wheel-install smoke clean.
* **Pure-stdlib fuzzy match.** :func:`difflib.get_close_matches` is the
  same matcher used by ``help_content.suggest_topics`` so the toolbox
  has one suggestion surface vocabulary.
"""

from __future__ import annotations

import difflib
from typing import Iterable, Optional


# ----------------------------------------------------------------------
# Fuzzy "did you mean" matching
# ----------------------------------------------------------------------


def suggest_command(typed: str, registry: Iterable[str]) -> list[str]:
    """Return up to three close matches for ``typed`` from ``registry``.

    Thin wrapper over :func:`difflib.get_close_matches` with the same
    ``cutoff=0.6`` heuristic used by ``help_content.suggest_topics``.
    Empty/blank input returns an empty list.
    """
    name = (typed or "").strip()
    if not name:
        return []
    names = [n for n in registry if n]
    if not names:
        return []
    return difflib.get_close_matches(name, names, n=3, cutoff=0.6)


# ----------------------------------------------------------------------
# argparse "invalid choice" rewriter
# ----------------------------------------------------------------------


def format_argparse_error(
    parser,  # argparse.ArgumentParser — typed loosely to avoid import cycles
    error_msg: str,
    command_names: Iterable[str],
) -> str:
    """Convert an argparse "invalid choice" error into NFO-voice output.

    ``error_msg`` is the raw string argparse emits; we look for the
    ``invalid choice: 'X'`` substring and pull the typed token. When we
    cannot find a typed token (the error was something else — missing
    argument, type error), we fall back to the raw error string.

    The return value is the full multi-line stderr block, ready for
    ``print(..., file=sys.stderr)``. No trailing newline.
    """
    typed = _extract_invalid_choice(error_msg)
    if not typed:
        # Not an invalid-choice error — just return the raw message
        # so the caller can pass it through unmodified.
        return error_msg.rstrip()

    matches = suggest_command(typed, command_names)
    lines: list[str] = []
    lines.append(f"dcent: '{typed}' is not a dcent command.")
    if matches:
        lines.append("   did you mean: " + ", ".join(matches))
    lines.append(
        "   try:          dcent help    ·    "
        "dcent --help    ·    dcent help getting-started"
    )
    return "\n".join(lines)


def _extract_invalid_choice(error_msg: str) -> Optional[str]:
    """Pull ``X`` out of an argparse ``invalid choice: 'X'`` message.

    Returns ``None`` when the message is not an invalid-choice error.
    Tolerates both quoting flavours argparse uses across Python
    versions.
    """
    if not error_msg:
        return None
    marker = "invalid choice:"
    idx = error_msg.find(marker)
    if idx < 0:
        return None
    tail = error_msg[idx + len(marker):].lstrip()
    # tail starts with a quoted token: either 'foo' or "foo".
    if not tail:
        return None
    quote = tail[0]
    if quote not in ("'", '"'):
        # Tolerate an unquoted token followed by whitespace / paren.
        end = 0
        while end < len(tail) and tail[end] not in (" ", "\t", "("):
            end += 1
        return tail[:end] or None
    end = tail.find(quote, 1)
    if end < 0:
        return None
    return tail[1:end] or None


# ----------------------------------------------------------------------
# Next-step hint catalog
# ----------------------------------------------------------------------


# Canonical "common failure mode -> follow-up command" table.
#
# Keys are ``(command_name, error_kind)``. ``error_kind`` is the
# normalized lower-case label the caller derives from the proof-ladder
# rung / exception class. The value is the literal hint line printed
# to stderr (no trailing newline).
#
# Easy to extend: add a key, ship a test. Do NOT widen this into a
# free-form ML system — the table is the spec.
NEXT_STEP_HINTS: dict[tuple[str, str], str] = {
    # install + ssh_unavailable -> the operator needs to bring SSH up first
    ("install", "ssh_unavailable"): (
        "try `dcent unlock <ip> --plan` to bring SSH up first"
    ),
    # verify-mining returned UNVERIFIABLE -> doctor for full triage
    ("verify-mining", "unverifiable"): (
        "try `dcent doctor <ip>` for a full triage"
    ),
    # fingerprint + ssh_unavailable -> bring SSH up first
    ("fingerprint", "ssh_unavailable"): (
        "try `dcent unlock <ip> --plan`"
    ),
    # flash + upload_rejected -> the legacy v1 web-upload path; suggest install
    ("flash", "upload_rejected"): (
        "try `dcent install <ip> --plan` instead — flash is legacy"
    ),
    # scan returned zero miners -> point at doctor for known IPs / wider range
    ("scan", "no_miners_found"): (
        "try a wider --range, or `dcent doctor <ip>` if you already know the IP"
    ),
    # unlock cycled every method without success
    ("unlock", "all_methods_failed"): (
        "try `dcent fingerprint <ip>` to confirm the board, "
        "then `dcent help unlock` for per-board notes"
    ),
    # backup couldn't authenticate (SSH unreachable / wrong creds)
    ("backup", "auth_failed"): (
        "try `dcent unlock <ip> --plan` first to enable SSH, "
        "then `dcent doctor <ip>` to confirm credentials"
    ),
    # eeprom decrypt failed on every bus / chip
    ("eeprom", "decrypt_failed"): (
        "try `dcent fingerprint <ip>` to confirm the board family — "
        "EEPROM keys are board-specific"
    ),
    # password recovery exhausted every default credential
    ("password", "all_creds_failed"): (
        "try `dcent unlock <ip> --plan` to enable SSH via signature bypass"
    ),
    # sdcard write target device not present / not detected
    ("sdcard", "device_not_found"): (
        "list candidates with `dcent sdcard devices`, "
        "then re-run `dcent sdcard write <img> --device <dev>`"
    ),
}


def next_step_hint(
    command: Optional[str],
    proof_state: Optional[str] = None,
    error_kind: Optional[str] = None,
) -> Optional[str]:
    """Return the canonical follow-up line for a known failure mode.

    Lookup precedence:
      1. ``(command, error_kind)`` — exact key match.
      2. ``(command, proof_state)`` — for callers that pass the
         proof-ladder rung directly.
      3. ``None`` when neither matches.

    The function is intentionally side-effect-free; the caller decides
    whether to print, stash, or ignore the hint.
    """
    if not command:
        return None
    cmd = command.strip().lower()
    for key in (error_kind, proof_state):
        if not key:
            continue
        hit = NEXT_STEP_HINTS.get((cmd, key.strip().lower()))
        if hit:
            return hit
    return None


__all__ = [
    "suggest_command",
    "format_argparse_error",
    "next_step_hint",
    "NEXT_STEP_HINTS",
]
