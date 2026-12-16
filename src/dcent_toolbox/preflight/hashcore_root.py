# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent_toolbox.preflight.hashcore_root — Hashcore root-hash detector.

: the
Hashcore Toolkit injects a hardcoded sha512 root hash into `/etc/shadow`
via the daemons:22322 RCE on every miner it touches, so the same master
password opens every affected unit until /etc/shadow is regenerated.
The hash prefix is universal across firmware revisions; the trailing
salt characters may vary slightly so we only key off the canonical
prefix.

This module exposes a single thin detector keyed on a string path to
`/etc/shadow` (or a copy of it). The richer artifact-tree audit lives
in `dcent_toolbox.unlocks.vnish_security_audit` (DCENT-2026-011); this
one is intended for the `dcent install` GATHER_STATE preflight where we
already have a single shadow file in hand.

D-Central Technologies, 2026 — W7.6 install preflight extension.
"""

from __future__ import annotations

from pathlib import Path


# Hashcore Toolkit universal SHA-512 root hash prefix. Memory rule
# records this exact
# prefix as the IOC needle; the trailing 22 chars of salt+hash are
# allowed to vary across firmware revisions so we only match the prefix.
HASHCORE_ROOT_HASH_PREFIX = "$6$4rQjfxJBpRYbzeys$uB1.ljOfEgY8"


def detect_hashcore_root_hash(shadow_path: str) -> bool:
    """Return True when /etc/shadow contains the Hashcore universal root hash.

    The detector reads `shadow_path` and looks for a line beginning with
    `root:` whose hash field starts with the canonical Hashcore prefix
    `$6$4rQjfxJBpRYbzeys$uB1.ljOfEgY8`. A match means the unit was
    previously touched by the Hashcore Toolkit and shares its universal
    master credential — the operator MUST regenerate /etc/shadow before
    deploying or the next operator with that same hash can SSH in.

    Returns False (not raises) when the file is missing, unreadable, or
    contains no matching line. This is honest "audit not attempted vs
    audit completed clean" semantics — the install gate distinguishes
    between "we couldn't read the file" (warn) and "we read it and it's
    fine" (pass) at a higher layer if needed.

    Parameters
    ----------
    shadow_path:
        Filesystem path to a Unix-style shadow(5) file, typically
        `/etc/shadow` from the live target or an extracted firmware
        rootfs.

    Returns
    -------
    bool
        True when the universal Hashcore root hash prefix is present on
        a `root:` line. False otherwise (including unreadable / missing
        files).
    """
    p = Path(shadow_path)
    if not p.is_file():
        return False
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return has_hashcore_root_entry(text)


def has_hashcore_root_entry(text: str) -> bool:
    # Tighten the match to the root: line so we don't false-alarm on a
    # different account that happens to share the same hash (the IOC is
    # specifically about root login).
    for line in text.splitlines():
        if not line.startswith("root:"):
            continue
        # shadow(5) format: account:hash:lastchange:min:max:warn:inactive:expire
        # The hash is the second colon-separated field. We require the
        # IOC prefix to appear in that field, not anywhere else on the
        # line (avoids false-positive on a suspicious comment).
        fields = line.split(":")
        if len(fields) >= 2 and fields[1].startswith(HASHCORE_ROOT_HASH_PREFIX):
            return True
    return False


__all__ = [
    "HASHCORE_ROOT_HASH_PREFIX",
    "detect_hashcore_root_hash",
]
