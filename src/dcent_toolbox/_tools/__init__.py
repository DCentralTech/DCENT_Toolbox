# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) D-Central Technologies — https://d-central.tech
"""Bundled standalone helper scripts (vendored into the package).

The toolbox's advanced ASIC reverse-engineering engines (``core/asic/fpga_regs``,
``core/asic/init_gen``, ``core/asic/pic_analyze``, ``core/live/fpga_regdump``),
the Stratum V1↔V2 proxy (``core/stratum/proxy``), and the SSH node-transport
fallback (``transport/ssh``/``ssh_session``) wrap a handful of small, self-
contained standalone scripts. They are vendored **inside the package** here so a
published package install and a standalone source checkout are fully
self-contained — no dependency on any directory outside the package.

:func:`resolve` returns the path to a bundled helper, in priority order:
  1. an operator override directory (``DCENT_TOOLS_DIR``),
  2. the vendored copy shipped inside this package (wheel-safe), then
  3. a sibling ``tools/`` directory up the tree (development-monorepo fallback).
It returns ``None`` if the named helper can't be found anywhere — callers either
raise their own clear error (the asic engines) or degrade gracefully (the SSH
node fallback, which is secondary to the core ``paramiko`` transport).
"""
from __future__ import annotations

import os
from pathlib import Path

_BUNDLED_DIR = Path(__file__).resolve().parent


def resolve(name: str) -> "Path | None":
    """Locate a bundled helper script by filename (e.g. ``"ssh_cmd.js"``)."""
    # 1. Operator override wins (DCENT_TOOLS_DIR — see core/env_registry.py).
    env_dir = os.environ.get("DCENT_TOOLS_DIR", "").strip()
    if env_dir:
        cand = Path(env_dir) / name
        if cand.is_file():
            return cand
    # 2. The vendored copy shipped inside the package (always present in a wheel).
    bundled = _BUNDLED_DIR / name
    if bundled.is_file():
        return bundled
    # 3. Development-monorepo fallback: a sibling tools/ dir somewhere up the tree.
    for ancestor in _BUNDLED_DIR.parents:
        cand = ancestor / "tools" / name
        if cand.is_file():
            return cand
    return None
