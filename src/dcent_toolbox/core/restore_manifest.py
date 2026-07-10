# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""A13 — Restore-to-stock manifest for S19j Pro and S21 (Amlogic).

Source: goldmine finding s7-IC9, s19-IC5.

Tracks the known-good stock Bitmain firmware archives extracted to
research/extractions/antminer-stock/{s19jpro,s21}/. Each entry
carries the SHA256 of the ``_summary.json`` descriptor file (self-integrity
check) and the SHA256 of the original firmware archive from the descriptor
(provenance check).  The ``verified_revertable`` flag is ``False`` (UNKNOWN
placeholder) until runtime verification passes; it flips to ``True`` only
when the on-disk ``_summary.json`` hash matches the baked-in expected value.

Design principles
-----------------
* **Read-only.** No entry in this module writes to disk, contacts a miner,
  or modifies any archive.
* **Fail-closed.** Any SHA256 mismatch immediately resets
  ``verified_revertable`` to ``False`` and raises a tamper flag.
* **Tamper-detection.** ``build_manifest`` re-computes SHA256 on every call;
  stale or modified ``_summary.json`` files trigger the tamper path.

SHA256 values baked into ``_CATALOG`` were computed on 2026-06-10 from the
in-tree corpus at
research/extractions/antminer-stock/{s19jpro,s21}/
using Python's ``hashlib.sha256``.  Re-run ``build_manifest(root)`` to
validate them at any time without touching the miner.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Iterator, Optional


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RestoreManifestEntry:
    """A single firmware-archive entry in the restore-to-stock catalog.

    Attributes:
        model: Board family slug — ``"s19jpro"`` or ``"s21"``.
        version: Version sub-directory name, e.g. ``"stock-20210515"``.
        summary_rel_path: Path to the ``_summary.json`` descriptor,
            relative to the research/extractions/antminer-stock/
            directory.
        expected_summary_sha256: SHA256 of the ``_summary.json`` file as
            computed on 2026-06-10.  Used for tamper-detection.
        source_sha256: SHA256 of the original firmware archive recorded
            inside ``_summary.json``; authoritative provenance reference.
        verified_revertable: ``True`` iff the on-disk ``_summary.json`` hash
            matched ``expected_summary_sha256`` during the last
            :func:`build_manifest` call.  Starts as ``False`` (UNKNOWN
            placeholder) until verification runs.
    """

    model: str
    version: str
    summary_rel_path: str  # relative to antminer-stock/
    expected_summary_sha256: str
    source_sha256: str
    verified_revertable: bool = False  # placeholder — flipped by build_manifest


# ---------------------------------------------------------------------------
# Baked-in catalog
#
# SHA256 values computed 2026-06-10 from the in-tree corpus.
# Run build_manifest() to verify them at any time.
# ---------------------------------------------------------------------------

_CATALOG: tuple[RestoreManifestEntry, ...] = (
    # --- S19j Pro Zynq stock archives ---
    RestoreManifestEntry(
        model="s19jpro",
        version="stock-20210515",
        summary_rel_path="s19jpro/stock-20210515/_summary.json",
        expected_summary_sha256=(
            "4ccb8052de40a803e8cffa1cad0351e71f4f2a0ec4b7064dc14f16a67c90c7ef"
        ),
        source_sha256=(
            "43abfeb4955e64cc90e1d468dbf772abbec6b7ff05cd5fbbc58ff7e0481dc557"
        ),
    ),
    RestoreManifestEntry(
        model="s19jpro",
        version="stock-20210622",
        summary_rel_path="s19jpro/stock-20210622/_summary.json",
        expected_summary_sha256=(
            "0ad4de462a1a75c2cd223381a7389ffb9a14cb2b0de6c28a91704a0d64825bc5"
        ),
        source_sha256=(
            "cb3302b81f854a9155c34dec073873114331028c449943758453ea2bbbf89491"
        ),
    ),
    RestoreManifestEntry(
        model="s19jpro",
        version="stock-20211119",
        summary_rel_path="s19jpro/stock-20211119/_summary.json",
        expected_summary_sha256=(
            "fc672c31fdf12f258a7614a239e5bc91add4db15208a54985c09448d5788b910"
        ),
        source_sha256=(
            "a1f659689ade81ca1d674629d49a5a26fe83fd5f9dd518762ca1ec0397b7669f"
        ),
    ),
    RestoreManifestEntry(
        model="s19jpro",
        version="stock-20221226_dup2",
        summary_rel_path="s19jpro/stock-20221226_dup2/_summary.json",
        expected_summary_sha256=(
            "6014591cc271f6471a46d4d771ed8d0c2fd22d22a5b785a1ac4b4d2402344240"
        ),
        source_sha256=(
            "47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5"
        ),
    ),
    RestoreManifestEntry(
        model="s19jpro",
        version="stock-20221226_dup3",
        summary_rel_path="s19jpro/stock-20221226_dup3/_summary.json",
        expected_summary_sha256=(
            "6014591cc271f6471a46d4d771ed8d0c2fd22d22a5b785a1ac4b4d2402344240"
        ),
        source_sha256=(
            "47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5"
        ),
    ),
    # --- S21 Amlogic unlock archive ---
    RestoreManifestEntry(
        model="s21",
        version="unknown-any",
        summary_rel_path="s21/unknown-any/_summary.json",
        expected_summary_sha256=(
            "81bb4f449c13c27772daaff7926731f07058b41a0312de89dbc798782d55e4e9"
        ),
        source_sha256=(
            "53e72bb4083c66103f27c93c2a553a5486619e9945dab0d27ef25d81ea4f5ac8"
        ),
    ),
)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def catalog() -> tuple[RestoreManifestEntry, ...]:
    """Return the immutable catalog of baked-in manifest entries.

    Entries have ``verified_revertable=False`` (placeholder).  Call
    :func:`build_manifest` to obtain entries with live verification results.
    """
    return _CATALOG


def _sha256_file(path: Path) -> Optional[str]:
    """Compute the SHA256 of *path* and return the hex digest, or ``None``
    on any I/O error."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def build_manifest(
    extractions_root: Path,
) -> list[RestoreManifestEntry]:
    """Build a verified manifest from the on-disk corpus.

    Walks ``extractions_root/antminer-stock/{s19jpro,s21}/`` and for each
    entry in :func:`catalog` computes the SHA256 of the ``_summary.json``
    file on disk.  An entry's ``verified_revertable`` is flipped to
    ``True`` iff the computed SHA256 matches ``expected_summary_sha256``
    exactly.  On mismatch or file-not-found the entry keeps
    ``verified_revertable=False`` (UNKNOWN / tamper-flagged).

    Args:
        extractions_root: Path to the research/extractions/ directory
            (i.e. ``antminer-stock/`` is a subdirectory of it).

    Returns:
        List of :class:`RestoreManifestEntry` objects with live
        ``verified_revertable`` values.
    """
    antminer_stock = extractions_root / "antminer-stock"
    result: list[RestoreManifestEntry] = []

    for entry in _CATALOG:
        summary_path = antminer_stock / entry.summary_rel_path
        actual_sha256 = _sha256_file(summary_path)

        if (
            actual_sha256 is not None
            and actual_sha256.lower() == entry.expected_summary_sha256.lower()
        ):
            result.append(replace(entry, verified_revertable=True))
        else:
            # File absent, unreadable, or SHA256 mismatch → tamper / unknown.
            result.append(replace(entry, verified_revertable=False))

    return result


def iter_verified(
    entries: list[RestoreManifestEntry],
) -> Iterator[RestoreManifestEntry]:
    """Yield only entries whose ``verified_revertable`` is ``True``."""
    for e in entries:
        if e.verified_revertable:
            yield e


def check_manifest_integrity(
    extractions_root: Path,
) -> tuple[list[RestoreManifestEntry], list[RestoreManifestEntry]]:
    """Split verified vs tampered/missing entries.

    Convenience wrapper around :func:`build_manifest`.

    Returns:
        A ``(verified, tampered)`` tuple where ``verified`` contains entries
        with ``verified_revertable=True`` and ``tampered`` contains those
        where the hash did not match or the file was absent.
    """
    entries = build_manifest(extractions_root)
    verified = [e for e in entries if e.verified_revertable]
    tampered = [e for e in entries if not e.verified_revertable]
    return verified, tampered
