"""Deterministic typed-authority package fixtures shared by install tests.

These builders deliberately model the package boundary that production loaders
establish: typed manifest fields, an immutable tar snapshot, and a SHA-256 over
that exact snapshot.  Tests must not treat ``InstallPackage.rootfs`` as though
it were the enclosing sysupgrade archive.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from typing import Any

from dcent_toolbox.core.install_package import InstallPackage, PackageManifest


_KERNEL_BYTES = b"test-kernel"
_METADATA_BYTES = b"DCENT_OS test metadata\n"
_TEST_RELEASE_KEY = b"K" * 32
_TEST_SIGNATURE = b"S" * 64


class _SignedAuthorityPackage(InstallPackage):
    """Cryptographically trusted package stand-in for non-crypto unit tests."""

    @property
    def signature_status(self) -> str:
        return "signed"

    def _verify_signature(self) -> str | None:
        return None


def _payload_declaration(path: str, payload: bytes) -> dict[str, object]:
    return {
        "path": path,
        "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }


def _archive_bytes(members: list[tuple[str, bytes]]) -> bytes:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for name, payload in members:
            member = tarfile.TarInfo(name=name)
            member.size = len(payload)
            member.mtime = 0
            member.mode = 0o644
            member.uid = 0
            member.gid = 0
            member.uname = ""
            member.gname = ""
            archive.addfile(member, io.BytesIO(payload))
    return stream.getvalue()


def _manifest_and_archive(
    *,
    rootfs: bytes,
    board_target: str,
    board_family: str,
    version: str,
    signed: bool,
    target_side_sysupgrade: bool | None,
    toolbox_install_mode: str,
    toolbox_target_side_sysupgrade: bool | None,
    installable: bool,
) -> tuple[PackageManifest, bytes, bytes]:
    prefix = f"sysupgrade-{board_target}"
    profile = (
        "dcentos.sysupgrade-authority/v1"
        if signed
        else "dcentos.sysupgrade-unsigned-lab/v1"
    )
    status = "release" if signed else "lab_unsigned"
    payloads: dict[str, dict[str, object]] = {
        "kernel": _payload_declaration(f"{prefix}/kernel", _KERNEL_BYTES),
        "rootfs": _payload_declaration(f"{prefix}/root", rootfs),
        "metadata": _payload_declaration(f"{prefix}/METADATA", _METADATA_BYTES),
    }
    if signed:
        payloads["verification_key"] = _payload_declaration(
            f"{prefix}/release_ed25519.pub",
            _TEST_RELEASE_KEY,
        )

    manifest_data: dict[str, Any] = {
        "schema": 1,
        "manifest_profile": profile,
        "product": "DCENT_OS",
        "package_type": "sysupgrade",
        "installable": installable,
        "artifact_maturity": "experimental",
        "board": board_target,
        "board_target": board_target,
        "version": version,
        "status": status,
        "payloads": payloads,
    }
    if board_family:
        manifest_data["board_family"] = board_family
    if target_side_sysupgrade is not None:
        manifest_data["target_side_sysupgrade"] = target_side_sysupgrade
    if toolbox_install_mode or toolbox_target_side_sysupgrade is not None:
        manifest_data["toolbox"] = {
            "install_mode": toolbox_install_mode,
            "target_side_sysupgrade": toolbox_target_side_sysupgrade,
        }

    manifest_bytes = json.dumps(
        manifest_data,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    members = [
        (f"{prefix}/MANIFEST.json", manifest_bytes),
        (f"{prefix}/kernel", _KERNEL_BYTES),
        (f"{prefix}/root", rootfs),
        (f"{prefix}/METADATA", _METADATA_BYTES),
    ]
    if signed:
        members.extend(
            [
                (f"{prefix}/MANIFEST.sig", _TEST_SIGNATURE),
                (f"{prefix}/release_ed25519.pub", _TEST_RELEASE_KEY),
            ]
        )
    archive = _archive_bytes(members)
    manifest = PackageManifest(
        schema=1,
        manifest_profile=profile,
        product="DCENT_OS",
        version=version,
        status=status,
        package_type="sysupgrade",
        maturity="experimental",
        installable=installable,
        board_family=board_family,
        board=board_target,
        board_target=board_target,
        target_side_sysupgrade=target_side_sysupgrade,
        toolbox_install_mode=toolbox_install_mode,
        toolbox_target_side_sysupgrade=toolbox_target_side_sysupgrade,
        checksums={
            "kernel": hashlib.sha256(_KERNEL_BYTES).hexdigest(),
            "rootfs": hashlib.sha256(rootfs).hexdigest(),
        },
        payload_paths={
            "kernel": f"{prefix}/kernel",
            "rootfs": f"{prefix}/root",
        },
    )
    return manifest, manifest_bytes, archive


def make_unsigned_lab_package(
    *,
    rootfs: bytes,
    board_target: str,
    board_family: str = "",
    version: str = "test-lab",
    target_side_sysupgrade: bool | None = None,
    toolbox_install_mode: str = "",
    toolbox_target_side_sysupgrade: bool | None = None,
    installable: bool = True,
) -> InstallPackage:
    manifest, manifest_bytes, archive = _manifest_and_archive(
        rootfs=rootfs,
        board_target=board_target,
        board_family=board_family,
        version=version,
        signed=False,
        target_side_sysupgrade=target_side_sysupgrade,
        toolbox_install_mode=toolbox_install_mode,
        toolbox_target_side_sysupgrade=toolbox_target_side_sysupgrade,
        installable=installable,
    )
    return InstallPackage(
        rootfs=rootfs,
        kernel=_KERNEL_BYTES,
        manifest=manifest,
        manifest_bytes=manifest_bytes,
        source_archive_bytes=archive,
        source_archive_sha256=hashlib.sha256(archive).hexdigest(),
        unsigned_lab_contract_validated=True,
    )


def make_signed_authority_package(
    *,
    rootfs: bytes,
    board_target: str,
    board_family: str = "",
    version: str = "test-release",
    target_side_sysupgrade: bool | None = None,
    toolbox_install_mode: str = "",
    toolbox_target_side_sysupgrade: bool | None = None,
    installable: bool = True,
) -> InstallPackage:
    manifest, manifest_bytes, archive = _manifest_and_archive(
        rootfs=rootfs,
        board_target=board_target,
        board_family=board_family,
        version=version,
        signed=True,
        target_side_sysupgrade=target_side_sysupgrade,
        toolbox_install_mode=toolbox_install_mode,
        toolbox_target_side_sysupgrade=toolbox_target_side_sysupgrade,
        installable=installable,
    )
    return _SignedAuthorityPackage(
        rootfs=rootfs,
        kernel=_KERNEL_BYTES,
        manifest=manifest,
        manifest_bytes=manifest_bytes,
        manifest_sig=_TEST_SIGNATURE,
        embedded_pubkey=_TEST_RELEASE_KEY,
        source_archive_bytes=archive,
        source_archive_sha256=hashlib.sha256(archive).hexdigest(),
    )
