# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Firmware artifact catalog for the Install Wizard.

The wizard's Step 3 (Artifact selection) consumes a curated list of
locally-available firmware artifacts: DCENT_OS sysupgrade tarballs,
bundled BraiinsOS SSH packages, and user-dropped artifacts. The
catalog discovers them on disk, parses the manifest (where present),
and reports back a :class:`FirmwareArtifact` per file.

Public API:

    from dcent_toolbox.tui.catalog import FirmwareArtifact, scan_catalog
"""

from __future__ import annotations

from .catalog import (
    FirmwareArtifact,
    FirmwareKind,
    DEFAULT_CATALOG_PATHS,
    inspect_artifact,
    scan_catalog,
)


__all__ = [
    "FirmwareArtifact",
    "FirmwareKind",
    "DEFAULT_CATALOG_PATHS",
    "inspect_artifact",
    "scan_catalog",
]
