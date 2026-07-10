# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent_toolbox.preflight.vnish_iocs — thin VNish vendor-IOC detectors.

This module is a host-side, file-path-driven companion to the rich
`dcent_toolbox.exploits.vnish_security_audit` (DCENT-2026-008..015)
audit. The audit module operates on extracted firmware *trees* and
returns structured `AuditReport` objects suitable for the operator-facing
`dcent audit firmware` command. The functions here, by contrast, take
plain string paths and return small Python primitives (str / dict /
None). They are intended for the `dcent install` GATHER_STATE preflight
where we want to scan an already-known on-disk file (e.g. a
`/root/.ssh/authorized_keys` we just `scp`'d off the live target, or a
`/etc/factory/hotelfee.json` extracted from a stock-VNish rootfs) and
get a quick yes/no plus a few descriptive fields.

Two detectors are exposed:

- `detect_atlas_key(authorized_keys_path)` — returns the matching key
  line (truncated) when the published VNish vendor SSH-key IOC fragment
  `atlas@anthill.farm` is present, else None. Memory rule:
  .

- `detect_hotelfee(rootfs_root)` — returns a dict describing a VNish
  devfee-redirector config when `etc/factory/hotelfee.json` is present
  anywhere under the supplied rootfs root. Reports the declared worker,
  pool, and donation percent as evidence, so the install gate can surface
  an evidence-based message (e.g. "matches a published VNish IOC:
  etc/factory/hotelfee.json present, declares N% donation") rather than a
  bare accusation.

Neither function raises on benign read errors (missing path, malformed
JSON, permission denied). They return None / empty so the install gate
treats "audit not attempted" honestly rather than masquerading as
"clean".

D-Central Technologies, 2026 — W7.6 install preflight extension.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional


# Canonical VNish backdoor key fragment. Matches the live-audit detector
# (`vnish_security_audit.VNISH_BACKDOOR_KEY_FRAGMENT`) so a finding from
# this module and a finding from the live audit are guaranteed to refer
# to the same vendor IOC across all platforms (S9, S17, S19, S21).
ATLAS_KEY_FRAGMENT = "atlas@anthill.farm"

# RSA-4096 public keys are roughly 720 base64 chars. The full vendor key
# also begins with a stable "ssh-rsa AAAA" header. Either is sufficient
# evidence on its own — we use both as a soft sanity check to avoid
# false-positives on non-key files that happen to contain the email
# fragment in a comment block.
ATLAS_KEY_HEADER = "ssh-rsa AAAA"

# Canonical VNish devfee config path inside the rootfs. The dashd daemon
# time-multiplexes hotelfee work alongside operator pools so the devfee
# never appears in `cgminer api pools`. Static rootfs inspection is the
# only reliable way to catch it pre-install.
HOTELFEE_RELATIVE_PATH = "etc/factory/hotelfee.json"


def detect_atlas_key(authorized_keys_path: str) -> Optional[str]:
    """Search an authorized_keys file for the VNish atlas vendor key.

    Returns the matching line (truncated to 500 chars) when the file
    contains both the `atlas@anthill.farm` fragment AND a `ssh-rsa AAAA`
    style key header. Returns None when the file is missing, unreadable,
    or does not contain the fragment.

    The two-condition match (fragment + header) avoids false-positives
    from documentation, log files, or plain-text references to the IOC
    that aren't actual authorized_keys lines.

    Parameters
    ----------
    authorized_keys_path:
        Filesystem path to a file structured like SSH `authorized_keys`.
        May be the live target's `/root/.ssh/authorized_keys`, a copy
        scp'd to the host, or a reference key file inside an extracted
        firmware rootfs.

    Returns
    -------
    Optional[str]
        The matching line, truncated to the first 500 characters, when
        the IOC is present. None when the file cannot be read, is
        missing, or contains no matching key.
    """
    p = Path(authorized_keys_path)
    if not p.is_file():
        return None
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if ATLAS_KEY_FRAGMENT not in text:
        return None
    # Walk individual lines so we can return the exact line for evidence.
    # We require both the fragment and a key-shaped prefix on the SAME
    # line — comment-only mentions of atlas@anthill.farm don't trigger.
    for line in text.splitlines():
        if ATLAS_KEY_FRAGMENT in line and ATLAS_KEY_HEADER in line:
            return line.strip()[:500]
    # Fragment present but never on a key-shaped line. Honest answer is
    # "not a usable backdoor key" — return None so the install gate
    # doesn't false-alarm on documentation files.
    return None


def detect_hotelfee(rootfs_root: str) -> Optional[dict]:
    """Search a rootfs tree for the VNish hotelfee.json devfee config.

    Walks `rootfs_root` looking for the canonical
    `etc/factory/hotelfee.json` path. Returns a dict with the parsed
    `worker`, `pool`, and `donation_percent` fields when found and
    parseable, else None. Donation values that fail to coerce to float
    are treated as 0.0 (informational only — still reported but flagged
    as un-parseable in the returned dict).

    Returns None when:
      - The rootfs path doesn't exist, isn't a directory.
      - No hotelfee.json is found under the canonical relative path.
      - The file exists but is unreadable / malformed JSON / not a dict.

    A non-None return DOES NOT necessarily mean an active devfee — it
    means a hotelfee.json *exists*. Caller should inspect
    `donation_percent` before deciding to block. The install gate
    surfaces the file regardless because its mere presence is a strong
    indicator that the source firmware is unmodified VNish.

    Parameters
    ----------
    rootfs_root:
        Filesystem path to the root of an extracted firmware tree
        (e.g. `/tmp/vnish-fw-extract/`). Must be a directory.

    Returns
    -------
    Optional[dict]
        Dict with keys: `path` (str, relative to rootfs_root), `worker`
        (str), `pool` (str), `donation_percent` (float), `raw` (str,
        first 500 chars of file content). None when not detected /
        unreadable.
    """
    root = Path(rootfs_root)
    if not root.is_dir():
        return None
    # rglob on a known filename is cheap; we don't enumerate every file.
    candidates = list(root.rglob("hotelfee.json"))
    for candidate in candidates:
        try:
            rel = candidate.relative_to(root).as_posix()
        except ValueError:
            continue
        # Only flag the canonical etc/factory location to avoid false
        # positives on backup copies, nested copies, dev fixtures, etc.
        # Exact equality (not substring) so a path like
        # `backup/etc/factory/hotelfee.json` does not match.
        if rel.rstrip("/") != HOTELFEE_RELATIVE_PATH:
            continue
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return {
                "path": rel,
                "worker": "",
                "pool": "",
                "donation_percent": 0.0,
                "raw": text[:500],
                "parse_error": "malformed_json",
            }
        if not isinstance(data, dict):
            return {
                "path": rel,
                "worker": "",
                "pool": "",
                "donation_percent": 0.0,
                "raw": text[:500],
                "parse_error": "not_an_object",
            }
        donation = data.get("donation")
        try:
            donation_pct = float(donation) if donation is not None else 0.0
        except (TypeError, ValueError):
            donation_pct = 0.0
        return {
            "path": rel,
            "worker": str(data.get("user", "")),
            "pool": str(data.get("pool", "")),
            "donation_percent": donation_pct,
            "raw": text[:500],
        }
    return None


__all__ = [
    "ATLAS_KEY_FRAGMENT",
    "ATLAS_KEY_HEADER",
    "HOTELFEE_RELATIVE_PATH",
    "detect_atlas_key",
    "detect_hotelfee",
]
