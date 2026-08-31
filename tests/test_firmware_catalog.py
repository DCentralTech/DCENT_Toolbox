"""Tests for the firmware artifact catalog (tui.catalog).

Covers:
  * Recognises DCENT_OS sysupgrade tarballs with the canonical
    ``sysupgrade-<family>/MANIFEST.json`` layout
  * Recognises bundled BraiinsOS SSH packages by filename shape
  * Rejects malformed / unrelated tarballs (warns, no raise)
  * Returns a stable, sorted list
  * Recognises supported_routes per family
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from dcent_toolbox.tui.catalog import (
    FirmwareArtifact,
    inspect_artifact,
    scan_catalog,
)


# ---------------------------------------------------------------------------
# Tar builders
# ---------------------------------------------------------------------------


def _make_sysupgrade_tar(
    tmp_path: Path,
    family: str,
    *,
    board_target: str | None = None,
    add_sig: bool = False,
    authority_profile: bool = True,
    kernel_size: int = 16,
    rootfs_size: int = 24,
) -> Path:
    """Create a minimal valid dcentos-sysupgrade-<family>.tar fixture."""
    name = f"dcentos-sysupgrade-{family}.tar"
    path = tmp_path / name
    dir_name = f"sysupgrade-{family}"
    target = board_target or family
    kernel_bytes = b"K" * kernel_size
    rootfs_bytes = b"R" * rootfs_size
    metadata_bytes = b"DCENT_OS\nBuild: test\n"
    release_key_bytes = b"K" * 32
    manifest = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-authority/v1",
        "product": "DCENT_OS",
        "family": "antminer",
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": "experimental",
        "board_family": "am1" if family.startswith("am1") else "am3",
        "board": target,
        "board_target": target,
        "version": "0.5.0",
        "status": "release",
        "payloads": {
            "kernel": {
                "path": f"{dir_name}/kernel",
                "size": len(kernel_bytes),
                "sha256": hashlib.sha256(kernel_bytes).hexdigest(),
            },
            "rootfs": {
                "path": f"{dir_name}/root",
                "size": len(rootfs_bytes),
                "sha256": hashlib.sha256(rootfs_bytes).hexdigest(),
            },
            "metadata": {
                "path": f"{dir_name}/METADATA",
                "size": len(metadata_bytes),
                "sha256": hashlib.sha256(metadata_bytes).hexdigest(),
            },
            "verification_key": {
                "path": f"{dir_name}/release_ed25519.pub",
                "size": len(release_key_bytes),
                "sha256": hashlib.sha256(release_key_bytes).hexdigest(),
            },
        },
    }
    if not authority_profile:
        manifest.pop("manifest_profile")
        manifest.pop("installable")
        manifest.pop("artifact_maturity")
    manifest_bytes = json.dumps(manifest).encode("utf-8")
    with tarfile.open(path, mode="w") as tf:
        for member_name, data in [
            (f"{dir_name}/METADATA", metadata_bytes),
            (f"{dir_name}/kernel", kernel_bytes),
            (f"{dir_name}/root", rootfs_bytes),
            (f"{dir_name}/release_ed25519.pub", release_key_bytes),
            (f"{dir_name}/SHA256SUMS",
             b"ok  metadata\nok  kernel\nok  root\n"),
            (f"{dir_name}/MANIFEST.json", manifest_bytes),
        ]:
            info = tarfile.TarInfo(name=member_name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        if add_sig:
            sig = b"\x00" * 64  # placeholder Ed25519 signature
            info = tarfile.TarInfo(name=f"{dir_name}/MANIFEST.sig")
            info.size = len(sig)
            tf.addfile(info, io.BytesIO(sig))
    return path


def _make_braiinsos_pkg(tmp_path: Path, family: str = "am1-s9") -> Path:
    """Create a placeholder bundled BraiinsOS SSH package (just touch it)."""
    name = f"braiins-os_{family}_ssh_22.08.1-plus.tar.gz"
    path = tmp_path / name
    path.write_bytes(b"placeholder\n")
    return path


def _make_random_tar(tmp_path: Path) -> Path:
    path = tmp_path / "unrelated.tar.gz"
    path.write_bytes(b"not a real tar")
    return path


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_inspect_dcentos_sysupgrade_am1_s9(tmp_path: Path):
    p = _make_sysupgrade_tar(tmp_path, "am1-s9")
    art = inspect_artifact(p)
    assert art is not None
    assert art.kind == "dcentos-sysupgrade"
    assert art.family == "am1-s9"
    assert "am1-sysupgrade-ab" in art.supported_routes
    assert art.signed is False
    assert art.version == "0.5.0"
    assert art.sha256  # was hashed


def test_inspect_dcentos_sysupgrade_am3_s21(tmp_path: Path):
    p = _make_sysupgrade_tar(tmp_path, "am3-s21", board_target="am3-s21")
    art = inspect_artifact(p)
    assert art is not None
    assert art.family == "am3-aml-s21"
    # AMLCtrl carve-out — both salvage + lab routes shown.
    assert "am3-control-board-replacement" in art.supported_routes
    assert "amlogic-s21-stock-rootfs_window_lab" in art.supported_routes


def test_inspect_dcentos_sysupgrade_am3_s19k_is_evidence_only(tmp_path: Path):
    p = _make_sysupgrade_tar(tmp_path, "am3-s19k", board_target="am3-s19k")
    art = inspect_artifact(p)
    assert art is not None
    assert art.family == "am3-aml-s19kpro"
    assert "am3-control-board-replacement" in art.supported_routes
    assert "amlogic-s19k-persistent-evidence-gap" in art.supported_routes
    assert "stock-amlogic-stock-rootfs_window_lab" not in art.supported_routes


def test_inspect_dcentos_sysupgrade_am3_s19jpro_uses_specific_route(tmp_path: Path):
    p = _make_sysupgrade_tar(tmp_path, "am3-s19jpro", board_target="am3-s19jpro")
    art = inspect_artifact(p)
    assert art is not None
    assert art.family == "am3-aml-s19jpro"
    assert "am3-control-board-replacement" in art.supported_routes
    assert "amlogic-s19jpro-stock-rootfs_window_lab" in art.supported_routes
    assert "stock-amlogic-stock-rootfs_window_lab" not in art.supported_routes


def test_inspect_dcentos_signed_flag(tmp_path: Path):
    p = _make_sysupgrade_tar(tmp_path, "am2-s19jpro", add_sig=True)
    art = inspect_artifact(p)
    assert art is not None
    assert art.signed is False
    assert "signature sidecar present but unverified" in art.notes


def test_inspect_legacy_sysupgrade_has_no_authorized_routes(tmp_path: Path):
    p = _make_sysupgrade_tar(
        tmp_path,
        "am2-s19jpro",
        add_sig=True,
        authority_profile=False,
    )
    art = inspect_artifact(p)
    assert art is not None
    assert art.signed is False
    assert art.supported_routes == ()
    assert "non-authorizing" in art.notes


def test_inspect_dcentos_sysupgrade_am2_s17p_aliases_to_s17_family(tmp_path: Path):
    p = _make_sysupgrade_tar(tmp_path, "am2-s17p", board_target="am2-s17p")
    art = inspect_artifact(p)
    assert art is not None
    assert art.family == "am2-s17"
    assert art.supported_routes == ("stock-am2-s17-evidence-gap",)


def test_inspect_braiinsos_ssh_package(tmp_path: Path):
    p = _make_braiinsos_pkg(tmp_path)
    art = inspect_artifact(p)
    assert art is not None
    assert art.kind == "braiinsos-ssh"
    assert art.family == "am1-s9"
    assert art.signed is True       # bundled artifact trusted by provenance
    assert "stock-s9-two-reboot" in art.supported_routes


def test_inspect_rejects_unrelated_tar(tmp_path: Path):
    p = _make_random_tar(tmp_path)
    art = inspect_artifact(p)
    assert art is None


def test_inspect_rejects_malformed_manifest(tmp_path: Path):
    """Tar with the right name but no MANIFEST.json is rejected."""
    p = tmp_path / "dcentos-sysupgrade-am1-s9.tar"
    with tarfile.open(p, mode="w") as tf:
        info = tarfile.TarInfo(name="sysupgrade-am1-s9/root")
        info.size = 4
        tf.addfile(info, io.BytesIO(b"data"))
    assert inspect_artifact(p) is None


def test_scan_catalog_returns_sorted_list(tmp_path: Path):
    # Three artifacts in mixed order.
    _make_sysupgrade_tar(tmp_path, "am3-s21",   board_target="am3-s21")
    _make_sysupgrade_tar(tmp_path, "am1-s9")
    _make_braiinsos_pkg(tmp_path)
    arts = scan_catalog([tmp_path])
    assert len(arts) == 3
    # Sorted by (family, kind, name) — am1-s9 first.
    families = [a.family for a in arts]
    assert families == ["am1-s9", "am1-s9", "am3-aml-s21"]


def test_scan_catalog_skips_missing_dirs(tmp_path: Path):
    missing = tmp_path / "does-not-exist"
    arts = scan_catalog([missing])
    assert arts == []


def test_scan_catalog_dedupes_by_resolved_path(tmp_path: Path):
    # Same file shows up under two scan paths via a junction-like setup.
    p = _make_sysupgrade_tar(tmp_path, "am1-s9")
    arts = scan_catalog([tmp_path, tmp_path])
    # Same file should only appear once.
    assert len([a for a in arts if a.path.name == p.name]) == 1
