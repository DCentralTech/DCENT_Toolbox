# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-4 integrator: HelpModal row replacement for F2.

The current ``HelpModal._HELP_ROWS`` table documents F2 as
the global F2 row. After this wave F2 opens the FleetOpsMenu, so the
row needs updating.

Usage (integrator merges into ``widgets/help.py``)::

    from .help import _HELP_ROWS
    from ..wave4_fleet_help import patch_help_rows

    _HELP_ROWS = patch_help_rows(_HELP_ROWS)

We also add a new section header for the Fleet Ops menu itself with
the keybindings the operator can use inside it (Space, F1, Esc).

Placeholder F-key rows are intentionally not added here; the help modal
should document only usable controls.
"""

from __future__ import annotations

from typing import Iterable


# Rows to inject under "Fleet Ops Menu" context.
FLEET_OPS_HELP_ROWS: list[tuple[str, str, str]] = [
    ("Enter",  "Select operation",               "Fleet Ops Menu"),
    ("Space",  "Cycle scope (All/Selected/...)", "Fleet Ops Menu"),
    ("→",      "Cycle scope",                    "Fleet Ops Menu"),
    ("F1",     "Open this help (stacked)",       "Fleet Ops Menu"),
    ("Esc",    "Close menu",                     "Fleet Ops Menu"),
    # Per-target plan table that fires for write/destructive fleet ops
    ("Space",  "Toggle row selection",           "Fleet Plan Table"),
    ("Y",      "Authorise selected subset",      "Fleet Plan Table"),
    ("A",      "Select all eligible rows",       "Fleet Plan Table"),
    ("N",      "Deselect all rows",              "Fleet Plan Table"),
    ("Esc",    "Cancel plan",                    "Fleet Plan Table"),
]


def patch_help_rows(
    rows: Iterable[tuple[str, str, str]],
) -> list[tuple[str, str, str]]:
    """Return a copy of ``rows`` with F2 rewritten + fleet rows appended.

    Idempotent: re-patching does nothing.
    """
    out: list[tuple[str, str, str]] = []
    f2_seen = False
    for key, action, context in rows:
        if key == "F2" and context == "global":
            out.append(("F2", "Fleet Ops Menu", "global"))
            f2_seen = True
        else:
            out.append((key, action, context))
    if not f2_seen:
        # Defensive — if the row wasn't there, add it after F1.
        for idx, (key, _action, context) in enumerate(out):
            if key == "F1" and context == "global":
                out.insert(idx + 1, ("F2", "Fleet Ops Menu", "global"))
                break

    # Append fleet-ops + fleet-plan context rows if not already present.
    existing_keys = {(k, c) for k, _a, c in out}
    for key, action, context in FLEET_OPS_HELP_ROWS:
        if (key, context) in existing_keys:
            continue
        out.append((key, action, context))
        existing_keys.add((key, context))
    return out


__all__ = ["FLEET_OPS_HELP_ROWS", "patch_help_rows"]
