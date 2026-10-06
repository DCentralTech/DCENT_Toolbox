"""DCENT_OS image-posture resolution (WS-A4, 2026-09-01).

Python mirror of dcentos/scripts/lib/release_posture.sh — the
canonical build-time resolver. RELEASE is the DEFAULT image posture
(operator decision T-OP-7, closing the 2026-08-19 Security NO-GO that the
shipped image was DEV-credentialed):

* An explicitly-set, non-empty ``DCENT_RELEASE_IMAGE`` always wins (truthy
  spelling -> RELEASE, anything else -> DEV). An explicit value can never be
  overridden by the lab alias, so a release driver can never be silently
  downgraded by a leaked lab variable.
* Otherwise a truthy ``DCENT_DEV_IMAGE`` selects the DEV/LAB posture. This is
  the ONE canonical opt-out for dev/lab/bench flows.
* Otherwise — nothing set — the posture is RELEASE (the shipped default).

Runtime daemons never consult these variables; they key off the
``/etc/dcentos/release-image`` marker stamped by
``scripts/lib/release_image_provision.sh``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

_TRUTHY = {"1", "true", "TRUE", "yes", "YES", "y", "Y"}


def _truthy(value: str | None) -> bool:
    # Exact shell-parity with release_posture.sh (no case folding): the same
    # spellings the POSIX resolver accepts, no more, no less.
    return (value or "").strip() in _TRUTHY


def release_image_posture(env: Mapping[str, str] | None = None) -> bool:
    """Return True when the effective image posture is RELEASE.

    Mirrors ``dcent_release_posture_is_release`` from
    ``scripts/lib/release_posture.sh`` exactly; keep the two in sync.
    """
    source = os.environ if env is None else env
    explicit = (source.get("DCENT_RELEASE_IMAGE") or "").strip()
    if explicit:
        return _truthy(explicit)
    if _truthy(source.get("DCENT_DEV_IMAGE")):
        return False
    return True


def dev_image_opt_out(env: Mapping[str, str] | None = None) -> bool:
    """Return True when an explicit DEV/LAB opt-out is in effect."""
    return not release_image_posture(env)
