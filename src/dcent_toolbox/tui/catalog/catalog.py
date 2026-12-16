# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Firmware artifact catalog.

Scans well-known on-disk locations for usable install artifacts:

  * ``DCENT_ARTIFACT_DIR`` or ``DCENT_FIRMWARE_DIR`` — published release
    folders with the whole-archive signature beside each eligible tar.
  * dcentos/output/ (or env override) — DCENT_OS sysupgrade
    tarballs in the ``dcentos-sysupgrade-<family>.tar`` shape, with an
    internal ``sysupgrade-<family>/MANIFEST.json`` describing kernel +
    rootfs payloads, SHA256s, and the target board family.
  * packages/ — bundled BraiinsOS SSH package
    (``braiins-os_am1-s9_ssh_*.tar.gz``). The bundled package is the
    canonical bridge artifact for stock-S9 two-reboot installs.
  * ``~/.dcent/firmware/`` if it exists — operator-dropped artifacts
    in the supported artifact formats.
  * Repo-relative ``firmware-archive/`` if it exists (VNish .tar.gz
    library; flagged as ``kind="stock-bitmain"`` for completeness even
    though the wizard does not flash from there).

The scanner is deliberately read-only and side-effect-free. It does
NOT mutate the install machinery, does NOT contact any device, and
gracefully tolerates missing directories.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Literal, Optional, Tuple

from dcent_toolbox.core.artifact_contract import (
    ArtifactInspectionError,
    inspect_archive_contract,
    install_rejection,
)
from dcent_toolbox.core.artifact_locator import default_search_roots
from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core.published_sysupgrade import published_sysupgrade_target


_LOG = logging.getLogger(__name__)


FirmwareKind = Literal["dcentos-sysupgrade", "braiinsos-ssh", "stock-bitmain"]


# Family vocabulary — must match the planner route keys consumed by
# ``tui.install.routes``. The set is finite and locked.
KNOWN_FAMILIES: frozenset[str] = frozenset({
    "am1-s9",
    "am2-s17",
    "am2-s19",
    "am2-s19pro",
    "am2-s19jpro",
    "am3-aml-s19jpro",
    "am3-aml-s21",
    "am3-aml-s21pro",
    "am3-aml-s19kpro",
    "am3-bb-s19jpro",
    "cv1835-s19jpro",
    "cv1835-s19kpro",
    "cv1835-s21",
})


@dataclass(frozen=True)
class FirmwareArtifact:
    """One discoverable firmware artifact.

    The wizard uses these to populate Step 3. The ``supported_routes``
    list maps to the planner's route-key vocabulary so the wizard can
    filter artifacts by the route picked in Step 2.
    """

    path: Path
    family: str          # see KNOWN_FAMILIES
    kind: FirmwareKind
    version: str         # manifest-declared or filename-derived; "" if unknown
    sha256: str          # sha256 of the artifact file on disk
    size_bytes: int
    signed: bool         # MANIFEST.sig verified, or BraiinsOS bundled (trusted)
    supported_routes: tuple[str, ...] = field(default_factory=tuple)
    notes: str = ""
    release_board_target: str = ""

    @property
    def display_name(self) -> str:
        """Short label for Step 3 list rows."""
        v = f" {self.version}" if self.version else ""
        return f"{self.path.name}{v}"

    @property
    def size_mib(self) -> float:
        return self.size_bytes / (1024 * 1024)


# Default locations scanned. Order matters: earlier entries are searched
# first so canonical build output wins over operator-dropped duplicates.
def _default_catalog_paths() -> tuple[Path, ...]:
    """Compute the default catalog scan paths.

    Robust to where the package lives — a source checkout under any directory
    name, or a pip-installed wheel in ``site-packages``. Scan paths that only
    exist in a development checkout are added best-effort; a missing one is
    silently skipped (the scanner already tolerates non-existent dirs), so a
    standalone install never depends on a particular layout. Order matters:
    earlier entries are searched first.
    """
    # Operator-selected search roots shared with the CLI locator.
    paths = [path.expanduser() for path in default_search_roots()]

    pkg_root = Path(__file__).resolve()

    # 2. A `packages/` directory next to the source tree, located name-agnostically
    #    by walking up from this file (covers a checkout under any repo name).
    for ancestor in pkg_root.parents:
        cand = ancestor / "packages"
        if cand.is_dir():
            paths.append(cand)
            break

    # 3. The per-user firmware drop directory (always a valid target).
    paths.append(Path.home() / ".dcent" / "firmware")

    # 4. Development-monorepo conveniences — added ONLY if they actually exist,
    #    so a standalone public install never references sibling projects.
    try:
        toolbox_root = pkg_root.parents[4]
        if toolbox_root.name == "dcent-toolbox":
            projects_dir = toolbox_root.parent
            for extra in (
                projects_dir / "dcentos" / "output",
                projects_dir.parent / "firmware-archive",
            ):
                if extra.is_dir():
                    paths.append(extra)
    except IndexError:
        pass

    # De-duplicate while preserving order.
    seen: set[Path] = set()
    ordered: list[Path] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            ordered.append(p)
    return tuple(ordered)


DEFAULT_CATALOG_PATHS: tuple[Path, ...] = _default_catalog_paths()


# ---------------------------------------------------------------------------
# Individual artifact inspection
# ---------------------------------------------------------------------------


def _hash_file(path: Path, chunk: int = 65536) -> str:
    """SHA256 the file at ``path``. Returns hex digest, or "" on error."""
    try:
        h = hashlib.sha256()
        with path.open("rb") as f:
            while True:
                buf = f.read(chunk)
                if not buf:
                    break
                h.update(buf)
        return h.hexdigest()
    except OSError as exc:
        _LOG.debug("hash failed for %s: %s", path, exc)
        return ""


def _read_member(tf: tarfile.TarFile, name: str) -> Optional[bytes]:
    """Read a single tarfile member by name; return None if missing."""
    try:
        member = tf.getmember(name)
    except KeyError:
        return None
    fobj = tf.extractfile(member)
    if fobj is None:
        return None
    try:
        return fobj.read()
    finally:
        fobj.close()


def _inspect_dcentos_sysupgrade(path: Path) -> Optional[FirmwareArtifact]:
    """Inspect a DCENT_OS sysupgrade tarball.

    Expected layout::

        dcentos-sysupgrade-<family>.tar
        └── sysupgrade-<family>/
            ├── MANIFEST.json   (schema=1)
            ├── METADATA
            ├── kernel
            ├── root            (rootfs)
            └── SHA256SUMS

    Signature-file presence is not signature proof. This read-only catalog
    marks DCENT_OS artifacts signed only after cryptographic verification;
    that verification belongs to package inspection and install preflight.
    Legacy manifests remain visible but advertise no install route.
    """
    try:
        # Filename hint — also used as a sanity check.
        stem = path.name
        if not stem.startswith("dcentos-sysupgrade-") or not stem.endswith(".tar"):
            return None
        contract = inspect_archive_contract(path)
        if (
            contract is None
            or contract.product != "DCENT_OS"
            or contract.package_type != "sysupgrade"
        ):
            return None
        authority_rejection = install_rejection(contract)
        family_hint = stem[len("dcentos-sysupgrade-"): -len(".tar")]
        with tarfile.open(path, mode="r") as tf:
            # Find the manifest. Default convention is sysupgrade-<family>/MANIFEST.json.
            manifest_name = f"sysupgrade-{family_hint}/MANIFEST.json"
            data = _read_member(tf, manifest_name)
            if data is None:
                # Scan for any MANIFEST.json — tolerate non-canonical layout.
                for name in tf.getnames():
                    if name.endswith("/MANIFEST.json"):
                        data = _read_member(tf, name)
                        manifest_name = name
                        break
            if data is None:
                _LOG.debug("no MANIFEST.json in %s", path)
                return None
            try:
                manifest = json.loads(data.decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                _LOG.debug("MANIFEST.json malformed in %s: %s", path, exc)
                return None
            # Required fields per the existing sysupgrade packager.
            schema = manifest.get("schema")
            package_type = manifest.get("package_type", "")
            board_target = manifest.get("board_target") or manifest.get("board") or ""
            payloads = manifest.get("payloads", {}) or {}
            kernel = payloads.get("kernel") or {}
            rootfs = payloads.get("rootfs") or {}
            if schema != 1 or package_type != "sysupgrade":
                _LOG.debug("unsupported manifest schema/type in %s", path)
                return None
            if not (kernel.get("sha256") and rootfs.get("sha256")):
                _LOG.debug("missing kernel/rootfs sha in %s", path)
                return None
            # Map board_target → wizard family vocabulary. The manifest
            # uses "am3-s21" etc., which already matches our keys with
            # a small extension for am3-aml variants.
            family = _normalize_family(board_target, family_hint)
            if family not in KNOWN_FAMILIES:
                _LOG.debug("unknown family %r in %s", family, path)
                # Still let it through with the literal value — the
                # wizard will mark it as unsupported but display it.
            # Signature side-car (optional).
            sig_member = manifest_name.rsplit("/", 1)[0] + "/MANIFEST.sig"
            has_sig = sig_member in set(tf.getnames())
            version = (manifest.get("version") or "").strip() or ""
        sha = _hash_file(path)
        size = path.stat().st_size
        authority_note = (
            f"non-authorizing: {authority_rejection}"
            if authority_rejection
            else "authority profile present; signature not verified by catalog"
        )
        signature_note = "signature sidecar present but unverified" if has_sig else "unsigned"
        notes = (
            f"board_target={board_target}, payloads=kernel+rootfs, "
            f"{authority_note}, {signature_note}"
        )
        return FirmwareArtifact(
            path=path,
            family=family,
            kind="dcentos-sysupgrade",
            version=version,
            sha256=sha,
            size_bytes=size,
            signed=False,
            supported_routes=(
                _routes_for_dcentos_family(family) if authority_rejection is None else ()
            ),
            notes=notes,
        )
    except (ArtifactInspectionError, OSError, tarfile.TarError) as exc:
        _LOG.debug("could not open %s as tar: %s", path, exc)
        return None


def _inspect_braiinsos_ssh(path: Path) -> Optional[FirmwareArtifact]:
    """Inspect a BraiinsOS SSH installer tarball.

    The bundled file shape is ``braiins-os_am1-s9_ssh_<version>.tar.gz``.
    We do not crack the archive — the file itself is the artifact, and
    its name carries the version + family. The bridge installer logic
    in ``core/braiins_installer.py`` validates it before use.
    """
    name = path.name
    if not name.startswith("braiins-os_") or "ssh" not in name:
        return None
    if not (name.endswith(".tar.gz") or name.endswith(".tar")):
        return None
    # Family: filename slice between "braiins-os_" and "_ssh_".
    try:
        family_slice = name.split("_", 2)[1]   # e.g. "am1-s9"
    except IndexError:
        return None
    family = family_slice if family_slice in KNOWN_FAMILIES else "am1-s9"
    version = ""
    # Try to extract version tail "_<version>.tar.gz"
    base = name.rsplit(".tar", 1)[0]
    parts = base.split("_ssh_", 1)
    if len(parts) == 2:
        version = parts[1]
    sha = _hash_file(path)
    size = path.stat().st_size
    return FirmwareArtifact(
        path=path,
        family=family,
        kind="braiinsos-ssh",
        version=version,
        sha256=sha,
        size_bytes=size,
        signed=True,  # bundled artifact is trusted by provenance
        supported_routes=("stock-s9-two-reboot", "braiinsos-bridge"),
        notes="bundled BraiinsOS+ SSH installer (bridge artifact)",
    )


def _inspect_stock_bitmain(path: Path) -> Optional[FirmwareArtifact]:
    """Inspect a stock/VNish Bitmain tarball.

    These are listed for completeness — the wizard never flashes from
    them directly. We classify them as ``stock-bitmain`` kind so the
    Step 3 selector can filter them out cleanly.
    """
    name = path.name
    if not (name.endswith(".tar.gz") or name.endswith(".tar")):
        return None
    # Skip our own packages.
    if name.startswith("dcentos-") or name.startswith("braiins-os_"):
        return None
    sha = _hash_file(path)
    size = path.stat().st_size
    family = "am1-s9"  # default; archive directories are mostly mixed
    return FirmwareArtifact(
        path=path,
        family=family,
        kind="stock-bitmain",
        version="",
        sha256=sha,
        size_bytes=size,
        signed=False,
        supported_routes=(),
        notes="stock/vendor firmware — informational, not flashed by wizard",
    )


def inspect_artifact(path: Path) -> Optional[FirmwareArtifact]:
    """Classify and inspect a single file path.

    Published packages enter the wizard after archive, manifest and payload
    verification. Other recognized formats retain their catalog metadata
    and are checked by their route's install preflight.
    """
    try:
        if not path.is_file():
            return None
    except OSError:
        return None
    name = path.name
    if target := published_sysupgrade_target(name):
        return _inspect_published_sysupgrade(path, target)
    if name.startswith("dcentos-sysupgrade-") and name.endswith(".tar"):
        return _inspect_dcentos_sysupgrade(path)
    if name.startswith("braiins-os_") and "ssh" in name:
        return _inspect_braiinsos_ssh(path)
    # Stock-bitmain pickup is opt-in and lower-confidence — only run
    # when the file lives under a directory called ``firmware-archive``.
    if "firmware-archive" in str(path).replace("\\", "/"):
        return _inspect_stock_bitmain(path)
    return None


# ---------------------------------------------------------------------------
# Family normalization + route mapping
# ---------------------------------------------------------------------------


# Map MANIFEST.board_target values (DCENT_OS packager vocabulary) to
# the wizard's family keys. The packager uses short keys; we expand to
# include the SoC family prefix the wizard cares about.
_BOARD_TARGET_ALIAS: dict[str, str] = {
    "am1-s9": "am1-s9",
    "am2-s17": "am2-s17",
    "am2-s17p": "am2-s17",
    "am2-s19": "am2-s19",
    "am2-s19pro": "am2-s19pro",
    "am2-s19j": "am2-s19jpro",
    "am2-s19jpro": "am2-s19jpro",
    # am3 Amlogic variants (Antminer S19j Pro / S21 / S19k Pro on
    # Amlogic A113D control board).
    "am3-s19jpro": "am3-aml-s19jpro",
    "am3-s21": "am3-aml-s21",
    "am3-s21pro": "am3-aml-s21pro",
    "am3-s19k": "am3-aml-s19kpro",
    "am3-s19kpro": "am3-aml-s19kpro",
    # am3-bb (AM335x BeagleBone-class carrier).
    "am3-bb-s19jpro": "am3-bb-s19jpro",
    # cv1835 (Cvitek CV1835 carrier — lab only).
    "cv1835-s19jpro": "cv1835-s19jpro",
    "cv1835-s19kpro": "cv1835-s19kpro",
    "cv1835-s21": "cv1835-s21",
}


def _normalize_family(board_target: str, filename_hint: str) -> str:
    """Return the canonical family key for a manifest's board_target.

    Falls back to the filename slice if the manifest is silent.
    """
    target = (board_target or "").strip().lower()
    if target in _BOARD_TARGET_ALIAS:
        return _BOARD_TARGET_ALIAS[target]
    hint = filename_hint.strip().lower()
    if hint in _BOARD_TARGET_ALIAS:
        return _BOARD_TARGET_ALIAS[hint]
    return target or hint or "unknown"


# Mapping from family → list of planner route keys that a DCENT_OS
# sysupgrade can drive. Lab-only routes are included; the route
# classifier (``tui.install.routes``) is responsible for gating them
# on the rest of the preflight evidence.
_FAMILY_ROUTES: dict[str, tuple[str, ...]] = {
    "am1-s9":           ("am1-sysupgrade-ab",),
    "am2-s19":          ("stock-am2-s19-evidence-gap",),
    "am2-s17":          ("stock-am2-s17-evidence-gap",),
    "am2-s19pro":       ("am2-sysupgrade-ab", "am2-braiins-bridge"),
    "am2-s19jpro":      ("am2-sysupgrade-ab", "am2-braiins-bridge"),
    "am3-aml-s19jpro":  ("am3-control-board-replacement",
                         "amlogic-s19jpro-stock-rootfs_window_lab"),
    "am3-aml-s21":      ("am3-control-board-replacement",
                         "amlogic-s21-stock-rootfs_window_lab"),
    "am3-aml-s21pro":   ("amlogic-s21pro-stock-rootfs_window_lab",),
    "am3-aml-s19kpro":  ("am3-control-board-replacement",
                         "amlogic-s19k-persistent-evidence-gap"),
    "am3-bb-s19jpro":   (
        "stock-am3-bb-sd_first_boot",
        "luxos-am3-bb-uninstall-then-stock-sd_first_boot",
    ),
}


def _routes_for_dcentos_family(family: str) -> tuple[str, ...]:
    return _FAMILY_ROUTES.get(family, ())


def _inspect_published_sysupgrade(path: Path, target: str) -> FirmwareArtifact | None:
    try:
        package = InstallPackage.load(path, release_board_target=target)
        archive = package.source_archive_bytes
        if not archive or package.validate() or package.signature_status != "signed":
            return None
    except (OSError, RuntimeError, ValueError, tarfile.TarError):
        _LOG.debug("Published archive refused in firmware catalog: %s", path, exc_info=True)
        return None
    family = _normalize_family(target, "")
    return FirmwareArtifact(
        path=path,
        family=family,
        kind="dcentos-sysupgrade",
        version=package.manifest.version,
        sha256=package.source_archive_sha256,
        size_bytes=len(archive),
        signed=True,
        supported_routes=_routes_for_dcentos_family(family),
        notes="Published archive and signed manifest verified.",
        release_board_target=target,
    )


# ---------------------------------------------------------------------------
# Catalog scan
# ---------------------------------------------------------------------------


def scan_catalog(
    paths: Optional[Iterable[Path]] = None,
    *,
    follow_subdirs: bool = False,
) -> list[FirmwareArtifact]:
    """Walk the configured directories and return every artifact we
    recognise.

    Order: deterministic — sorted by ``(family, kind, path.name)`` so
    tests + the wizard always see the same list.

    ``follow_subdirs`` is False by default — we only look at direct
    children of each scan path. Set True to recurse one level (used by
    test fixtures).
    """
    seen: set[Path] = set()
    out: list[FirmwareArtifact] = []
    scan_paths = list(paths) if paths is not None else _default_catalog_paths()
    for root in scan_paths:
        try:
            if not root.exists() or not root.is_dir():
                continue
        except OSError:
            continue
        candidates = _iter_candidates(root, follow_subdirs=follow_subdirs)
        for child in candidates:
            try:
                resolved = child.resolve()
            except OSError:
                resolved = child
            if resolved in seen:
                continue
            artifact = inspect_artifact(child)
            if artifact is None:
                continue
            seen.add(resolved)
            out.append(artifact)
    out.sort(key=lambda a: (a.family, a.kind, a.path.name))
    return out


def _iter_candidates(
    root: Path, *, follow_subdirs: bool
) -> Iterable[Path]:
    """Yield every file under ``root`` we might want to inspect."""
    try:
        for entry in root.iterdir():
            if entry.is_file():
                yield entry
            elif follow_subdirs and entry.is_dir():
                try:
                    for sub in entry.iterdir():
                        if sub.is_file():
                            yield sub
                except OSError:
                    continue
    except OSError:
        return


__all__ = [
    "FirmwareArtifact",
    "FirmwareKind",
    "DEFAULT_CATALOG_PATHS",
    "KNOWN_FAMILIES",
    "scan_catalog",
    "inspect_artifact",
]
