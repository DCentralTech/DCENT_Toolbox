# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""
DCENTos Toolbox — Open-source Bitcoin miner management CLI.
D-Central Technologies, 2026.

Scan, unlock, flash, diagnose, and manage Bitcoin miners from your PC.
Multi-vendor: Bitmain, MicroBT, Canaan, BitAxe. Multi-firmware: stock,
BraiinsOS, VNish, DCENT_OS for Antminers, and DCENT_OS for ESP devices.
"""

from __future__ import annotations

# QA-6: single-source the version from the installed package metadata so
# the literal lives in exactly one place (``pyproject.toml``). The old
# hardcoded ``__version__ = "2.6.0"`` here drifted from pyproject across
# releases; reading ``importlib.metadata`` keeps ``dcent --version``, the
# banner, and the exit card honest to whatever wheel/editable-install is
# actually on PATH.
#
# Fallback: when the package is NOT installed as a distribution (e.g. a
# bare ``sys.path`` checkout with no ``.dist-info``/``.egg-info``, or a
# frozen build), ``importlib.metadata.version`` raises
# ``PackageNotFoundError`` and we fall back to ``_FALLBACK_VERSION``. Keep
# this fallback in sync with ``pyproject.toml`` as a best-effort default;
# the metadata path is authoritative whenever it resolves.
from importlib import metadata as _metadata

#: Best-effort default used only when package metadata is unavailable.
#: The installed-distribution version (read below) always wins when present.
_FALLBACK_VERSION = "2.6.0"

#: Distribution name as declared in ``pyproject.toml`` (``[project].name``).
_DIST_NAME = "dcent-toolbox"


def _resolve_version() -> str:
    """Resolve the package version from installed metadata, falling back
    to :data:`_FALLBACK_VERSION` when no distribution is discoverable.

    Never raises — a packaging edge case must not break ``import
    dcent_toolbox`` or ``dcent --version``.
    """
    try:
        return _metadata.version(_DIST_NAME)
    except _metadata.PackageNotFoundError:
        return _FALLBACK_VERSION
    except Exception:  # noqa: BLE001 — any metadata failure → safe default
        return _FALLBACK_VERSION


__version__ = _resolve_version()
__author__ = "D-Central Technologies"
__license__ = "GPL-3.0-only"
