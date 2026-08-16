# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bundled K230 stage loaders (official Canaan prebuilts — see PROVENANCE.md)."""

from __future__ import annotations

from pathlib import Path

LOADERS_DIR = Path(__file__).parent

__all__ = ["LOADERS_DIR"]
