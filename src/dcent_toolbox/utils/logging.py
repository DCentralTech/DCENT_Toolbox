# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Structured logging via Rich.

Exports:
  log     — module-level ``logging.Logger`` for the ``dcent`` namespace.
            All toolbox modules should import and use this logger.
  console — shared ``rich.console.Console`` (stderr) used by other modules
            for direct Rich printing (tables, panels, progress).

Usage:
  Call ``setup_logging()`` once at CLI startup (before any ``log.*`` call)
  to configure the log level and wire the Rich handler.  Omitting this call
  leaves the root logger unconfigured and ``log.*`` output may be silently
  swallowed or go to stdout in plain format.
"""

from __future__ import annotations

import logging

from rich.console import Console
from rich.logging import RichHandler

# Shared console instance
console = Console(stderr=True)


def setup_logging(verbose: bool = False, quiet: bool = False) -> None:
    """Configure structured logging with rich handler."""
    if quiet:
        level = logging.WARNING
    elif verbose:
        level = logging.DEBUG
    else:
        level = logging.INFO

    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(
            console=console,
            show_time=False,
            show_path=verbose,
            markup=True,
        )],
        force=True,
    )


log = logging.getLogger("dcent")
