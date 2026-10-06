# SPDX-License-Identifier: GPL-3.0-only
"""Exact S9i/S9j policy for the shared current-image integrity validator."""
from pathlib import Path

from dcent_toolbox.core.native_sd_image import ARTIFACTS as ARTIFACTS, validate_native_image
from dcent_toolbox.core.signed_zynq_sd_card import inspect_signed_zynq_card

TARGETS = frozenset({"am1-s9i", "am1-s9j"})
SCHEMA = "dcentos.am1_s9_sd_image_manifest.v1"


def validate_native_am1_image(path: Path, target: str) -> dict:
    if target not in TARGETS:
        raise ValueError("no current native AM1 variant image policy for this target")
    current = inspect_signed_zynq_card(path, target)
    if current is not None:
        return current
    return validate_native_image(path, target, schema=SCHEMA,
                                 manifest_target=target + "-sd-standalone",
                                 default_image="dcentos-sd.img")
