# SPDX-License-Identifier: GPL-3.0-only
"""Exact, packaged ext2 settings-compatibility records for native SD readers."""
from __future__ import annotations

from functools import lru_cache
from importlib.resources import files
import json
import re

from .native_sd_image import _unique

SCHEMA = "dcentos.native-sd-ext2-reviews/v1"
RESOURCE = "native_sd_ext2_reviews.json"
ROOT_BYTES = 128 * 1024**2
TARGETS = frozenset({"am1-s9se", "am1-s9k", "am1-s15", "am1-t15", "am2-s17e", "am2-t17e"})
_DIGEST = re.compile(r"[0-9a-f]{64}")


def parse_catalog(raw: bytes) -> dict[str, dict[str, str]]:
    """Read the same exact catalog format in Toolbox and the review command."""
    document = json.loads(raw, object_pairs_hook=_unique)
    if (not isinstance(document, dict) or set(document) != {"schema", "targets"}
            or document["schema"] != SCHEMA or not isinstance(document["targets"], dict)):
        raise ValueError("invalid native ext2 review catalog")
    for target, roots in document["targets"].items():
        if target not in TARGETS or not isinstance(roots, dict) or not roots:
            raise ValueError("invalid target or empty native ext2 review group")
        if any(not _DIGEST.fullmatch(root) or not isinstance(supervisor, str) or not _DIGEST.fullmatch(supervisor)
               for root, supervisor in roots.items()):
            raise ValueError("invalid exact root or supervisor digest in native ext2 review catalog")
    return document["targets"]


@lru_cache(maxsize=1)
def _packaged_catalog() -> dict[str, dict[str, str]]:
    try:
        return parse_catalog((files("dcent_toolbox") / "data" / RESOURCE).read_bytes())
    except (OSError, ValueError):
        return {}


def reviewed_supervisor(target, root_artifact):
    """Return a settings-policy pin for a root already authenticated by its reader."""
    if (target not in TARGETS or not isinstance(root_artifact, dict)
            or root_artifact.get("bytes") != ROOT_BYTES or not isinstance(root_artifact.get("sha256"), str)):
        return None
    return _packaged_catalog().get(target, {}).get(root_artifact["sha256"])
