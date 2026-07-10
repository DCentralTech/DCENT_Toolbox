# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave 5b add-on ToolSpec entries for the Tool Bridge.

Surfaces 14 fleet ops, BitAxe operator workflow, and diagnostics+support
commands that previously only existed in the CLI. Sits alongside
:mod:`wave4_install_registry` and :mod:`wave4_axe_registry`; the integrator
splices ``ENTRIES`` into the main registry.

Three logical groups, three wrapper modules:

* ``wrappers.fleet`` — fleet-status / fleet-update / fleet-export /
  leaderboard / diff (5 entries).
* ``wrappers.bitaxe`` — autotune / ota-update / nvs-dump / nvs-read /
  stats-live (5 entries).
* ``wrappers.diagnostics_extras`` — diag-bundle / monitor / support /
  boot-phase (4 entries).

Total: 14 entries.

Integrator hook-up (see comments at bottom of :mod:`wave4_axe_registry`)::

    # in registry._build_registry
    from dcent_toolbox.tui.tools import wave5b_registry as _wave5b
    entries.extend(_wave5b.ENTRIES)

This module performs no work at import time beyond defining ENTRIES;
importing it is safe.
"""

from __future__ import annotations

from dcent_toolbox.tui.tools.wrappers import (
    bitaxe as _bitaxe,
    diagnostics_extras as _diag_extras,
    fleet as _fleet,
    ToolEntry,
)


# Order: fleet ops first (most discoverable in the palette), then
# BitAxe workflow, then diagnostics + support.
ENTRIES: list[ToolEntry] = [
    *_fleet.ENTRIES,
    *_bitaxe.ENTRIES,
    *_diag_extras.ENTRIES,
]


__all__ = ["ENTRIES"]
