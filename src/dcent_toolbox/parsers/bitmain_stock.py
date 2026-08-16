# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bitmain stock firmware parser for ``levels.json`` extraction.

Bitmain ships per-(model, hashboard) freq/voltage tables in
``levels.json`` inside their stock firmware tarballs. Format observed in
research/extractions/bitmain-stock-s19jpro-20221226/ reference
tree:

- Outer: ``firmware.bmu`` — Bitmain proprietary container with
  ``ab ab ab ab`` magic at offset 0 (138 MB on the reference S19j Pro
  bundle).
- Inside (post-``unpacked/inner/``): per-board control assets (``BB``,
  ``CVCtrl``, ``AMLCtrl`` for Zynq am2-s17 / Cvitek / Amlogic control
  boards) plus rootfs blobs (``BB_ramdisk.tar``, ``BBCtrl_rootfs.sqsh``,
  ``CVCtrl_BHB42XXX.tar``).
- Each rootfs (or extracted tree) carries ``etc/levels.json``. The
  reference tree has it at:
    * ``unpacked/inner/BB_extracted/etc/levels.json``
    * ``unpacked/inner/CVCtrl_extracted/etc/levels.json``

`levels.json` shape (validated against
`research/extractions/bitmain-stock-s19jpro-20221226/unpacked/inner/BB_extracted/etc/levels.json`)::

    {
      "config": [
        {
          "miner": "BHB42601",
          "levels": [
            {"frequency": 545, "voltage": 1340},
            {"frequency": 545, "voltage": 1360},
            ...
          ]
        },
        {
          "miner": "BHB42801",
          ...
        }
      ]
    }

Per-row units: frequency = MHz; voltage = millivolts (chip-rail). The
file ships flat (no per-step labels, no wattage, no hashrate).

This parser is a **read-only consumer** of the extraction tree. It never
writes to research/extractions/ and never contacts a miner.

Hashboard-to-chip mapping mirrors W5-D's
``scripts/migrate-baked-profiles.py`` ``HASHBOARD_TO_TARGET`` so the
output stays round-trip clean against the existing 15 wave-5 vendor
JSONs.

License: GPL-3.0 (D-Central Technologies).
"""

from __future__ import annotations

import json
import re
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional


# ---------------------------------------------------------------------------
# Public dataclasses.
# ---------------------------------------------------------------------------


@dataclass
class BitmainStockSource:
    """Provenance for a Bitmain stock firmware extraction.

    Returned by :func:`detect_source_metadata` so the importer can
    populate the ``source`` block of every emitted ``ProfileBundle`` with
    SHA-256 + version + extraction-by tags.
    """

    #: Detected miner-model token (e.g. ``"AntminerS19jProA"``) or
    #: ``"AntminerStockGeneric"`` if the tarball name doesn't disclose a
    #: model. CamelCase to match :func:`miner_model_camelcase` /
    #: ``power_profile_preset.rs`` Rust enum form.
    miner_model: str

    #: Human-readable firmware version label (e.g.
    #: ``"S19jPro_stock_2022-12-26"``).
    firmware_version: str

    #: SHA-256 hex digest of the source artifact (the .bmu / .tar.gz
    #: file the operator pointed at).
    sha256: str

    #: Filesystem path the source was extracted from (or scanned, when
    #: the operator passed an already-extracted directory).
    extraction_root: Path


@dataclass
class HashboardLevels:
    """One hashboard's freq/voltage table (post-mV→V conversion).

    Mirrors the per-row shape ``ProfileBundle.presets`` expects from
    dcentos/dcentrald/dcentrald-silicon-profiles/src/registry.rs
    (see ``Profile`` at ``lib.rs:108-189``), with vendor rows leaving
    ``wall_watts`` / ``hashrate_ths`` as ``None`` per W7-D's Option-wrapped
    fields.
    """

    hashboard: str
    chip: str  # snake_case ChipFamily wire form (e.g. ``"bm1362"``)
    levels: list[dict] = field(default_factory=list)
    #: Source path (relative to repo or the tarball root) for traceability.
    source_path: Optional[str] = None


# ---------------------------------------------------------------------------
# Hashboard -> chip / model mapping.
# The exact ASIC identities are cross-checked against DCENT_OS
# `hashboard_catalog.rs` and the held ePIC v1.22.0 jig/page corpus. The
# historical migration script is no longer present and its emitted metadata
# contained the stale BHB427/BHB428 -> BM1366 inference.
# ---------------------------------------------------------------------------


# Hashboard -> (miner_model snake_case, chip snake_case).
# Keep aligned with the committed DCENT_OS vendor profiles and exact hashboard
# catalog. Unknown suffixes must remain `unknown`, never inherit a family.
HASHBOARD_TO_TARGET: dict[str, tuple[str, str]] = {
    # BHB426xx — S19j Pro / variants (BM1362).
    "BHB42601": ("antminer_s19j_pro_a", "bm1362"),
    "BHB42603": ("antminer_s19j_pro_a", "bm1362"),
    "BHB42611": ("antminer_s19j_pro_plus", "bm1362"),
    "BHB42621": ("antminer_s19j_pro_a", "bm1362"),
    "BHB42631": ("antminer_s19j_pro_a", "bm1362"),
    "BHB42632": ("antminer_s19j_pro_a", "bm1362"),
    "BHB42641": ("antminer_s19j_pro_a", "bm1362"),
    "BHB42651": ("antminer_s19j_pro_a", "bm1362"),
    # Exact BHB427/BHB428 BM1362 rows. The held ePIC jig DB declares
    # ASIC address 0x1362 for all seven; BHB42701/BHB42801/BHB42831 also
    # have held matched pages whose lot-code letter C corroborates BM1362.
    "BHB42701": ("antminer_s19k_pro", "bm1362"),
    "BHB42801": ("antminer_s19", "bm1362"),
    "BHB42803": ("antminer_s19", "bm1362"),
    "BHB42811": ("antminer_s19", "bm1362"),
    "BHB42821": ("antminer_s19", "bm1362"),
    "BHB42831": ("antminer_s19", "bm1362"),
    "BHB42841": ("antminer_s19", "bm1362"),
}


def _hashboard_to_chip(hashboard: str) -> str:
    """Best-effort hashboard-prefix -> chip mapping.

    Uses the explicit ``HASHBOARD_TO_TARGET`` lookup first, then only the
    two prefix families independently adjudicated as uniform in the Rust
    EEPROM catalog. Unknown variants stay ``"unknown"``: a plausible-looking
    family guess is unsafe profile metadata.

    Rules (prefix -> chip):
      * ``BHB426`` -> ``bm1362``
      * ``BHB568`` / ``BHB569`` -> ``bm1366``

    BHB427, BHB428, BHB68, and A3HB spaces are exact-keyed elsewhere and
    deliberately have no prefix fallback here.
    """
    if hashboard in HASHBOARD_TO_TARGET:
        return HASHBOARD_TO_TARGET[hashboard][1]
    if hashboard.startswith("BHB426"):
        return "bm1362"
    if hashboard.startswith("BHB568") or hashboard.startswith("BHB569"):
        return "bm1366"
    return "unknown"


def _hashboard_to_miner_model(hashboard: str) -> str:
    """Return the snake_case ``miner_model`` for a known hashboard.

    Falls back to ``"antminer_stock_generic"`` if unmapped — caller
    (the importer) can override via ``--miner-model``.
    """
    if hashboard in HASHBOARD_TO_TARGET:
        return HASHBOARD_TO_TARGET[hashboard][0]
    # Heuristic fallbacks for not-yet-cataloged slugs.
    if hashboard.startswith("BHB68"):
        return "antminer_s21_pro"
    if hashboard.startswith("BHB56"):
        return "antminer_s19k_pro"
    if hashboard.startswith("BHB427"):
        return "antminer_s19k_pro"
    if hashboard.startswith("BHB426"):
        return "antminer_s19j_pro_a"
    if hashboard.startswith("BHB428"):
        return "antminer_s19"
    return "antminer_stock_generic"


# ---------------------------------------------------------------------------
# Detection.
# ---------------------------------------------------------------------------


#: First 4 bytes of the Bitmain ``firmware.bmu`` outer container. Confirmed
#: against
#: research/extractions/bitmain-stock-s19jpro-20221226/firmware.bmu
#: bytes 0..3.
BMU_MAGIC = b"\xab\xab\xab\xab"

#: Recognized stock-firmware tarball/container suffixes.
KNOWN_SUFFIXES = (".tar.gz", ".tgz", ".tar", ".bmu")


def detect_bitmain_stock(path: Path) -> bool:
    """Return ``True`` if ``path`` looks like a Bitmain stock firmware.

    Two acceptance gates so the importer can take either a real
    ``.bmu`` / ``.tar.gz`` or an already-unpacked extraction tree:

    1. **Container path:** suffix in ``KNOWN_SUFFIXES`` AND contents
       smell like Bitmain — either the ``firmware.bmu`` ``ab ab ab ab``
       magic at offset 0, or the tarball contains a ``BB``/``CVCtrl``/
       ``AMLCtrl`` member.
    2. **Directory path:** at least one of
       ``inner/BB_extracted``, ``inner/CVCtrl_extracted``, or any nested
       ``etc/levels.json`` is present (matches the layout of
       research/extractions/bitmain-stock-s19jpro-20221226/).
    """
    if not path.exists():
        return False
    if path.is_dir():
        # Directory acceptance — look for any descendant ``etc/levels.json``
        # OR the canonical extraction sub-trees.
        for marker in ("BB_extracted", "CVCtrl_extracted", "AMLCtrl_extracted"):
            if any(path.rglob(marker)):
                return True
        if any(path.rglob("levels.json")):
            return True
        return False

    # File acceptance.
    suffix = "".join(path.suffixes[-2:]).lower()  # captures ".tar.gz"
    if not (
        suffix in KNOWN_SUFFIXES
        or path.suffix.lower() in KNOWN_SUFFIXES
    ):
        return False

    # ``.bmu`` magic check (fast — first 4 bytes only).
    if path.suffix.lower() == ".bmu":
        try:
            with path.open("rb") as fh:
                head = fh.read(4)
            return head == BMU_MAGIC
        except OSError:
            return False

    # Tarball heuristic — peek member names.
    try:
        with tarfile.open(path, "r:*") as tf:
            for member in tf:
                name = member.name
                if (
                    "BB" in name
                    or "CVCtrl" in name
                    or "AMLCtrl" in name
                    or name.endswith("levels.json")
                ):
                    return True
                # Bound the scan — stock firmware tarballs are typically
                # small at the top, marker file appears in first 100
                # entries.
                if member.offset > 256 * 1024 and "BB" not in name:
                    break
    except (tarfile.ReadError, OSError):
        return False
    return False


# ---------------------------------------------------------------------------
# Extraction.
# ---------------------------------------------------------------------------


def extract_levels_json(source: Path, work_dir: Path) -> list[Path]:
    """Discover ``levels.json`` files reachable from ``source``.

    ``source`` may be:

    * A pre-extracted directory (e.g.
      research/extractions/bitmain-stock-s19jpro-20221226/) —
      in which case we ``rglob`` for ``levels.json``.
    * A ``.tar.gz`` / ``.tgz`` / ``.tar`` containing one or more
      ``etc/levels.json`` entries — extracted into ``work_dir``.
    * A nested-tarball ``.bmu`` / ``firmware.bmu`` outer container —
      best-effort: we attempt ``tarfile.open(...)`` (some Bitmain
      ``.bmu`` files have inner POSIX tar members; others use the
      proprietary ``ab ab ab ab`` framing and need the operator to
      pre-extract). When the proprietary form is detected, we return
      ``[]`` — the importer surfaces a "no levels.json found" error.

    Returns absolute paths. Empty list = nothing recoverable.
    """
    if source.is_dir():
        return sorted(source.rglob("levels.json"))

    if not source.is_file():
        return []

    suffix = path_suffix(source)
    paths: list[Path] = []

    if suffix in {".tar.gz", ".tgz", ".tar"}:
        try:
            with tarfile.open(source, "r:*") as tf:
                for member in tf:
                    if not member.isfile():
                        continue
                    if not member.name.endswith("levels.json"):
                        continue
                    out = work_dir / Path(member.name).name
                    # Avoid collisions if a tarball ships two
                    # ``etc/levels.json`` from BB + CVCtrl rootfs.
                    out = _unique_path(out)
                    fobj = tf.extractfile(member)
                    if fobj is None:
                        continue
                    out.write_bytes(fobj.read())
                    paths.append(out)
        except (tarfile.ReadError, OSError):
            return []
        return sorted(paths)

    # ``.bmu`` proprietary outer — try POSIX tar fallback (some are
    # plain), bail otherwise.
    if suffix == ".bmu":
        try:
            with tarfile.open(source, "r:*") as tf:
                for member in tf:
                    if member.isfile() and member.name.endswith("levels.json"):
                        out = work_dir / Path(member.name).name
                        out = _unique_path(out)
                        fobj = tf.extractfile(member)
                        if fobj is None:
                            continue
                        out.write_bytes(fobj.read())
                        paths.append(out)
        except (tarfile.ReadError, OSError):
            # Proprietary framing — operator must pre-extract.
            return []
        return sorted(paths)

    return []


def path_suffix(path: Path) -> str:
    """Return ``".tar.gz"`` / ``".tgz"`` / ``".tar"`` / ``".bmu"`` etc.

    Built-in :attr:`Path.suffix` only returns the final extension, which
    misclassifies ``.tar.gz``. This helper joins the last two suffixes
    when the trailing one is ``.gz``.
    """
    suffixes = [s.lower() for s in path.suffixes]
    if not suffixes:
        return ""
    if len(suffixes) >= 2 and suffixes[-1] == ".gz":
        return "".join(suffixes[-2:])
    return suffixes[-1]


def _unique_path(p: Path) -> Path:
    """Return a non-colliding sibling path of ``p`` (appends ``.1``, ``.2``...)."""
    if not p.exists():
        return p
    stem, suffix = p.stem, p.suffix
    parent = p.parent
    for n in range(1, 1000):
        candidate = parent / f"{stem}.{n}{suffix}"
        if not candidate.exists():
            return candidate
    raise RuntimeError(f"too many collisions for {p}")


# ---------------------------------------------------------------------------
# Parse.
# ---------------------------------------------------------------------------


def parse_levels_json(levels_path: Path) -> list[HashboardLevels]:
    """Parse one ``levels.json`` into per-hashboard records.

    The file uses ``{"config": [{"miner": "BHB...", "levels": [...]}]}``
    framing (see file header). Any entries under
    :attr:`HASHBOARD_TO_TARGET` are emitted; unmapped entries get a
    best-effort chip mapping via :func:`_hashboard_to_chip` so an
    operator can still see them in ``preview`` output.
    """
    raw = json.loads(levels_path.read_text(encoding="utf-8"))
    entries = raw.get("config", [])
    out: list[HashboardLevels] = []
    for entry in entries:
        hashboard = entry.get("miner", "").strip()
        if not hashboard:
            continue
        chip = _hashboard_to_chip(hashboard)
        rows = entry.get("levels", [])
        levels = []
        for idx, row in enumerate(rows):
            try:
                freq_mhz = int(row["frequency"])
                voltage_mv = int(row["voltage"])
            except (KeyError, TypeError, ValueError):
                continue
            levels.append(
                {
                    "step": idx,
                    "freq_mhz": freq_mhz,
                    # mV -> V (chip-rail). 4-decimal rounding mirrors
                    # scripts/migrate-baked-profiles.py:309.
                    "voltage_v": round(voltage_mv / 1000.0, 4),
                }
            )
        out.append(
            HashboardLevels(
                hashboard=hashboard,
                chip=chip,
                levels=levels,
                source_path=str(levels_path),
            )
        )
    return out


# ---------------------------------------------------------------------------
# Source metadata helpers.
# ---------------------------------------------------------------------------


_FW_VERSION_DATE_RE = re.compile(r"(\d{4})[-_]?(\d{2})[-_]?(\d{2})")


def detect_firmware_version(name: str) -> str:
    """Best-effort firmware version label from the source filename.

    Examples (based on names observed in
    research/firmware-archive/)::

        bitmain-stock-s19jpro-20221226     -> "S19jPro_stock_2022-12-26"
        S19jPro_v1.0.0_20221226.bmu        -> "S19jPro_v1.0.0_20221226"
        firmware.bmu                       -> "stock_unknown"
    """
    base = Path(name).name
    # Drop suffix(es).
    while True:
        stripped = Path(base).stem
        if stripped == base:
            break
        base = stripped
    if not base or base.lower() == "firmware":
        # Try parent dir name as a hint.
        parent = Path(name).parent.name
        if parent:
            base = parent
    if not base:
        return "stock_unknown"
    m = _FW_VERSION_DATE_RE.search(base)
    if m:
        # Normalize to the W5-D label form for the S19j Pro reference.
        date = f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
        prefix = base[: m.start()].strip("-_ ")
        if "s19jpro" in prefix.lower() or "s19j-pro" in prefix.lower():
            return f"S19jPro_stock_{date}"
        if prefix:
            return f"{prefix}_{date}"
        return f"stock_{date}"
    return base
