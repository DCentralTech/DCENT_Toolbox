# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave 4 — screen-side hook for opening :class:`MinerDetailScreen`.

This file is a companion to :mod:`wave4_detail_bindings`. The
integrator merges :func:`push_detail_for_focused` into
:mod:`screens.main` as a method, or alternatively keeps it standalone
and the mixin in :mod:`wave4_detail_bindings` references it.

The function deliberately tolerates many MainScreen shapes:

* If the screen has ``_miner_for_row`` + ``_current_row_index``, we
  use them.
* Else if the screen has ``_data`` (a :class:`MinerDataSource`), we
  fall through to ``devices()[cursor_row]``.
* Else we no-op and log a debug line.
"""

from __future__ import annotations

import logging
from typing import Optional

_LOG = logging.getLogger(__name__)


def push_detail_for_focused(screen) -> Optional[object]:
    """Push :class:`MinerDetailScreen` for the focused row on the screen.

    Returns the pushed screen instance for tests; returns ``None`` if
    nothing could be resolved.
    """
    miner = _resolve_focused_miner(screen)
    if miner is None:
        _LOG.debug("no focused miner to open detail page for")
        return None
    try:
        from .screens.detail import MinerDetailScreen
    except Exception as exc:  # noqa: BLE001
        _LOG.debug("MinerDetailScreen import failed: %s", exc)
        return None
    # Pass the data source through so the Overview tab can subscribe
    # rather than firing a redundant `info` call.
    data_source = getattr(screen, "_data", None)
    detail_screen = MinerDetailScreen(miner, data_source=data_source)
    try:
        screen.app.push_screen(detail_screen)
    except Exception as exc:  # noqa: BLE001
        _LOG.debug("push_screen(MinerDetailScreen) suppressed: %s", exc)
        return None
    return detail_screen


def _resolve_focused_miner(screen):
    """Try every supported shape; return the focused miner or ``None``."""
    # MainScreen helpers — preferred.
    cursor = getattr(screen, "_current_row_index", None)
    miner_for_row = getattr(screen, "_miner_for_row", None)
    if callable(cursor) and callable(miner_for_row):
        idx = cursor()
        if idx is not None:
            miner = miner_for_row(idx)
            if miner is not None:
                return miner
    # Fall back to data source devices().
    data = getattr(screen, "_data", None)
    if data is not None:
        try:
            devices = data.devices() or []
        except Exception:  # noqa: BLE001
            devices = []
        # Cursor row from the table.
        table = getattr(screen, "_devices_table", None)
        idx = None
        if table is not None:
            try:
                idx = int(table.cursor_row)
            except Exception:  # noqa: BLE001
                idx = None
        if idx is None:
            idx = 0
        if 0 <= idx < len(devices):
            return devices[idx]
    return None


__all__ = ["push_detail_for_focused"]
