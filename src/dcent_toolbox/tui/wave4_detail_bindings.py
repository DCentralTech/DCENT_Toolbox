# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave 4 — additional bindings + actions for the Miner Detail Page.

This module is deliberately separate from :mod:`tui.app` and
:mod:`tui.screens.main`. The wave-4 integrator merges these snippets
into ``app.py`` (BINDINGS + action stubs) and ``screens/main.py``
(BINDINGS + ``action_open_detail`` + ``action_open_detail_alt``).

The mixin classes :class:`DetailKeyAppMixin` (apps) and
:class:`DetailKeyScreenMixin` (main screen) provide a drop-in path the
integrator can use immediately by adding the mixin to the relevant
class's MRO — no manual edits to ``BINDINGS`` lists required.

Keys:

* ``shift+enter`` — open Miner Detail Page for the focused row.
* ``d``           — alternative shortcut ("details") with the same
  effect. Lowercase, single key, no modifier, mimicking the Discord
  pattern.
"""

from __future__ import annotations

import logging
from typing import Optional

from textual.binding import Binding


_LOG = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Public exports — the integrator can copy these into the existing
# BINDINGS lists verbatim. They are also re-exported here so unit tests
# can assert their shape.
# ---------------------------------------------------------------------------


DETAIL_APP_BINDINGS: list[Binding] = [
    # App-level fallback — fires when the screen mixin doesn't catch the
    # shortcut. The action delegates to the focused screen.
    Binding(
        "shift+enter",
        "open_miner_detail",
        "Detail",
        show=False,
        priority=True,
    ),
]


DETAIL_SCREEN_BINDINGS: list[Binding] = [
    # Main screen catches Shift+Enter when the DataTable has focus.
    Binding(
        "shift+enter",
        "open_detail",
        "Detail",
        show=False,
    ),
    # Lowercase ``d`` mirrors the "details" Discord shortcut, but is
    # only meaningful when the DEVICES table is focused — Textual
    # normally swallows plain letters for typed widgets like Input. We
    # rely on the binding being attached at screen scope (not app
    # scope) so input fields keep their typing behaviour.
    Binding(
        "d",
        "open_detail_alt",
        "Detail (alt)",
        show=False,
    ),
]


# ---------------------------------------------------------------------------
# Mixins — drop-in classes the integrator can attach to App / Screen.
# ---------------------------------------------------------------------------


class DetailKeyAppMixin:
    """Mixin to merge into :class:`DcentToolboxTUI`.

    Delegates the global ``Shift+Enter`` key to whichever screen is on
    top; that screen is expected to implement ``action_open_detail``.
    Falls back to a no-op if not present.
    """

    def action_open_miner_detail(self) -> None:  # type: ignore[no-redef]
        screen = self.screen  # type: ignore[attr-defined]
        action = getattr(screen, "action_open_detail", None)
        if callable(action):
            try:
                action()
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("action_open_detail suppressed: %s", exc)


class DetailKeyScreenMixin:
    """Mixin to merge into :class:`MainScreen`.

    Provides ``action_open_detail`` and ``action_open_detail_alt`` which
    both push the :class:`MinerDetailScreen` for the focused row.
    """

    def action_open_detail(self) -> None:  # type: ignore[no-redef]
        from .wave4_detail_screen_mixin import push_detail_for_focused
        push_detail_for_focused(self)

    def action_open_detail_alt(self) -> None:  # type: ignore[no-redef]
        from .wave4_detail_screen_mixin import push_detail_for_focused
        push_detail_for_focused(self)


__all__ = [
    "DETAIL_APP_BINDINGS",
    "DETAIL_SCREEN_BINDINGS",
    "DetailKeyAppMixin",
    "DetailKeyScreenMixin",
]
