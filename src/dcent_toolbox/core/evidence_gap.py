# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canonical single source for the `lab unit` evidence-gap target sentinel.

``203.0.113.78`` is the non-root stock-Amlogic evidence-gap install
target (root the project docs "Active Bench State"): it must NOT receive a
flash / OTA / factory-reset without an explicit operator acknowledgement
on top of the normal ``--yes`` gate.

The sentinel used to be copy-pasted as an independent
``frozenset({"203.0.113.78"})`` literal across the TUI wizards AND the
two primary CLI destructive paths (``cli/commands/install.py`` and
``cli/commands/factory_reset.py``). The CLI copies cited "the TUI package
is optional, so we can't import it" as the reason — but that only argued
against importing from the *TUI*, not from a TUI-independent **core**
module. This module is that core home:

* It has **no TUI / optional-dependency imports**, so a standalone CLI
  install (no ``[tui]`` extra) imports it just fine.
* :mod:`dcent_toolbox.tui.widgets.confirm` re-exports it as
  ``EVIDENCE_GAP_TARGETS`` (the canonical TUI owner all wizards share).
* ``install.py`` / ``factory_reset.py`` import it as ``EVIDENCE_GAP_IPS``.

Every surface therefore resolves to the **same frozenset object**, so a
future widening (or a typo in any one copy) is impossible to introduce
without tripping ``tests/test_evidence_gap_single_source.py``.

NEVER widen this set without operator authorisation — adding an IP here
silently over-gates installs, and removing `lab unit` silently disables the
protection entirely.
"""

from __future__ import annotations

import os

EVIDENCE_GAP_TARGETS: frozenset[str] = frozenset(
    ip.strip()
    for ip in os.environ.get("DCENT_EVIDENCE_GAP_TARGETS", "").split(",")
    if ip.strip()
)

__all__ = ["EVIDENCE_GAP_TARGETS"]
