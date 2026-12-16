# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Shared free-space/staging preflight for every flash-writing route.

Adversarial campaign 2026-11-03, ``INSTALL-VS-BITMAIN.md`` F-05: no flash
route checked whether its staging target could hold the staged payload
before starting destructive work. Bitmain's own updater stages into a
dedicated, self-repairing UBI ``update_file`` volume (auto
``flash_erase``+``ubiformat`` on attach failure); our routes staged into
whatever happened to be free on the target's ``/data`` or ``/tmp`` (the
AML route staged a ≤40 MiB uImage **plus a same-size readback dump into
the /tmp tmpfs of the live stock OS**), discovered only by a mid-flow
ENOSPC whose fail surface was ``"Unexpected error: …"`` or a bare
``None``.

Contract for every route that uploads a payload before flashing:

* compute the EXACT staged bytes the route will place on the staging
  filesystem — including artifacts that COEXIST (a same-size readback
  dump dumped before the candidate is removed, in-place chunk
  reassembly, on-target workspace extraction);
* probe the staging filesystem's free space BEFORE any destructive
  operation (the payload upload itself is the first destructive op);
* refuse with exact numbers — required, available, at which path;
* fail closed when the probe cannot be read: an unmeasured staging
  filesystem is not an infinite one.

The one pre-existing check this module unifies vocabulary with is the
ad-hoc ``df -Pk /data`` gate in ``installer.py``'s persistent
TARGET_SYSUPGRADE lane (landed 2026-05-07, before the campaign) and
``braiins_installer``'s ``/tmp`` floor; both remain in place.

Local (host-side) staging — SD image builds, AML autoscript media
authoring — uses :func:`require_local_staging_space` on the output
directory's filesystem.
"""

from __future__ import annotations

import os
from pathlib import Path

MIB = 1024 * 1024

# Small, documented headroom for co-staged runtime artifacts that ride
# the staging filesystem but are not worth byte-exact accounting:
# stage1 logs, run/verify JSON, fs metadata. Flash routes add this on
# top of their exact payload computation.
STAGING_HEADROOM_BYTES = 1 * MIB


class StagingSpaceError(RuntimeError):
    """A staging target cannot (or may not) hold the staged payload.

    Raised by the local helper; remote routes map the same message onto
    their own failure contracts. Carries the numbers so callers and
    tests can assert on them.
    """

    def __init__(
        self,
        message: str,
        *,
        path: str,
        required_bytes: int,
        available_bytes: int,
    ) -> None:
        super().__init__(message)
        self.path = path
        self.required_bytes = required_bytes
        self.available_bytes = available_bytes


def describe_bytes(count: int) -> str:
    """Humanize a byte count as ``"<N.N> MiB"`` (1 decimal, ≥1.0 MiB)."""
    if count >= MIB:
        return f"{count / MIB:.1f} MiB"
    return f"{count / 1024:.0f} KiB"


def parse_df_available_bytes(output: str, mount: str) -> int | None:
    """Extract available bytes for ``mount`` from ``df`` output.

    Tolerates both POSIX ``df -P`` and BusyBox plain ``df`` (identical
    six-column local rows: ``Filesystem 1K-blocks Used Available Use%
    Mounted-on`` — ``Available`` is the 3rd token from the end). A row
    whose last token equals the mount path wins; otherwise the last
    plausible data row is used. Long-device-name wrapped output (only
    possible with non-POSIX ``df``) fails closed → ``None``.
    """
    if not output:
        return None
    rows = [line for line in output.splitlines() if line.strip()]
    fallback: int | None = None
    for line in reversed(rows):
        tokens = line.split()
        if len(tokens) < 6:
            continue
        available = tokens[-3]
        if not available.isdigit():
            continue
        kib = int(available)
        if tokens[-1] == mount:
            return kib * 1024
        if fallback is None:
            fallback = kib * 1024
    return fallback


def build_df_probe(mount: str) -> str:
    """POSIX-first ``df`` probe for a staging mount (BusyBox fallback)."""
    return f"df -Pk {mount} 2>/dev/null || df -k {mount} 2>/dev/null"


def format_staging_refusal(
    mount: str, required_bytes: int, available_bytes: int
) -> str:
    """Exact-numbers refusal: need X, have Y, at path Z."""
    return (
        f"staging preflight refused at {mount}: "
        f"need {describe_bytes(required_bytes)} ({required_bytes} bytes), "
        f"have {describe_bytes(available_bytes)} ({available_bytes} bytes) free"
    )


def evaluate_remote_staging(
    probe_output: str | None, mount: str, required_bytes: int
) -> str | None:
    """Decide a remote staging preflight; ``None`` = proceed.

    Every non-None return is a refusal message carrying the exact
    numbers (or the fail-closed unreadable-probe reason). Remote flash
    routes call this BEFORE their first upload/erase and map the
    returned message onto their own failure contract.
    """
    available = parse_df_available_bytes(probe_output or "", mount)
    return _refuse_or_none(mount, required_bytes, available)


def evaluate_remote_staging_kb(
    free_kb_text: str | None, mount: str, required_bytes: int
) -> str | None:
    """Same decision for probes that pre-extract the Available KiB number.

    Scripts that fold the probe into an existing round-trip (e.g. the
    stock-S9 validate script, constrained by the 2048-byte dropbear
    command buffer) emit ``DATA_FREE_KB=$(df … | awk 'NR==2{print $4}')``
    — a bare KiB integer (or empty on any df failure). This variant
    consumes that number with the same fail-closed refusal vocabulary.
    """
    available: int | None = None
    text = (free_kb_text or "").strip()
    if text.isdigit():
        available = int(text) * 1024
    return _refuse_or_none(mount, required_bytes, available)


def _refuse_or_none(
    mount: str, required_bytes: int, available: int | None
) -> str | None:
    if available is None:
        return (
            f"staging preflight failed at {mount}: could not read free "
            f"space (df output unreadable) — refusing before any upload "
            f"or erase; the route stages {describe_bytes(required_bytes)} "
            f"({required_bytes} bytes) there"
        )
    if available < required_bytes:
        return format_staging_refusal(mount, required_bytes, available)
    return None


def local_staging_free_bytes(
    directory: str | Path, *, statvfs=os.statvfs
) -> int:
    """Free bytes on the filesystem holding ``directory``.

    Walks up to the nearest existing ancestor so not-yet-created output
    directories resolve to their parent filesystem. Raises
    ``OSError`` if no ancestor exists.
    """
    probe = Path(directory)
    while not probe.exists():
        probe = probe.parent
    return statvfs(probe).f_bavail * statvfs(probe).f_frsize


def require_local_staging_space(
    directory: str | Path,
    required_bytes: int,
    *,
    statvfs=os.statvfs,
) -> None:
    """Refuse (with exact numbers) when the host staging fs is too small.

    Raises :class:`StagingSpaceError` — call sites with their own
    operator-facing exception type re-raise ``str(exc)`` in that type so
    the numbers survive.
    """
    probe = Path(directory)
    try:
        available = local_staging_free_bytes(probe, statvfs=statvfs)
    except OSError as exc:
        raise StagingSpaceError(
            f"staging preflight failed at {probe}: could not stat the "
            f"output filesystem ({exc}); refusing before building or "
            f"writing — the route stages {describe_bytes(required_bytes)} "
            f"({required_bytes} bytes) there",
            path=str(probe),
            required_bytes=required_bytes,
            available_bytes=-1,
        ) from exc
    if available < required_bytes:
        raise StagingSpaceError(
            format_staging_refusal(str(probe), required_bytes, available),
            path=str(probe),
            required_bytes=required_bytes,
            available_bytes=available,
        )
