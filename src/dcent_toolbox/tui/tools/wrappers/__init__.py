# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-category wrappers for the Tool Bridge.

Each wrapper module exposes a list of :class:`ToolEntry` (specs paired
with their async callable). ``registry`` consumes those lists.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional

from dcent_toolbox.tui.tools import ToolResult, ToolSpec


@dataclass(frozen=True)
class ToolEntry:
    """Internal pairing of a ToolSpec with its dispatch callable.

    ``handler`` receives the resolved arguments and the current
    asyncio event loop and returns a fully populated :class:`ToolResult`.
    """

    spec: ToolSpec
    handler: Callable[..., Awaitable[ToolResult]]


__all__ = ["ToolEntry"]
