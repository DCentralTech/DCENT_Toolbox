from __future__ import annotations

import io
import hashlib
import json
import tarfile
from pathlib import Path

import pytest

from dcent_toolbox.core.artifact_contract import (
    ArtifactInspectionError,
    NonInstallableArtifactError,
    inspect_archive_contract,
    inspect_directory_contract,
    install_rejection,
    web_upload_rejection,
)
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest


def _write_tar(path: Path, members: list[tuple[str, bytes]]) -> None:
    with tarfile.open(path, "w") as archive:
        for name, payload in members:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(payload))


def _analysis_manifest(**overrides: object) -> bytes:
    manifest: dict[str, object] = {
        "schema": 1,
        "product": "DCENT_OS",
        "package_type": "offline_analysis",
        "maturity": "NOT_IMPLEMENTED",
        "installable": False,
        "board_target": "cv1835-s19jpro",
    }
    manifest.update(overrides)
    return json.dumps(manifest).encode()


def _sysupgrade_manifest(**overrides: object) -> bytes:
    manifest: dict[str, object] = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-authority/v1",
        "product": "DCENT_OS",
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": "experimental",
        "board": "am1-s9",
        "board_target": "am1-s9",
        "version": "test",
        "status": "release",
        "payloads": {
            "kernel": {
                "path": "sysupgrade-am1-s9/kernel",
                "size": 1,
                "sha256": "00" * 32,
            },
            "rootfs": {
                "path": "sysupgrade-am1-s9/root",
                "size": 1,
                "sha256": "00" * 32,
            },
            "metadata": {
                "path": "sysupgrade-am1-s9/METADATA",
                "size": 1,
                "sha256": "00" * 32,
            },
            "verification_key": {
                "path": "sysupgrade-am1-s9/release_ed25519.pub",
                "size": 1,
                "sha256": "00" * 32,
            },
        },
    }
    manifest.update(overrides)
    return json.dumps(manifest).encode()


def _unsigned_lab_manifest(**overrides: object) -> bytes:
    kernel = b"kernel"
    root = b"hsqsroot"
    metadata = b"metadata"
    prefix = "sysupgrade-am1-s9"
    manifest: dict[str, object] = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-unsigned-lab/v1",
        "product": "DCENT_OS",
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": "experimental",
        "board": "am1-s9",
        "board_target": "am1-s9",
        "version": "0.20.1-lab",
        "status": "lab_unsigned",
        "payloads": {
            "kernel": {
                "path": f"{prefix}/kernel",
                "size": len(kernel),
                "sha256": hashlib.sha256(kernel).hexdigest(),
            },
            "rootfs": {
                "path": f"{prefix}/root",
                "size": len(root),
                "sha256": hashlib.sha256(root).hexdigest(),
            },
            "metadata": {
                "path": f"{prefix}/METADATA",
                "size": len(metadata),
                "sha256": hashlib.sha256(metadata).hexdigest(),
            },
        },
    }
    manifest.update(overrides)
    return json.dumps(manifest).encode()


def test_nested_offline_analysis_contract_is_typed_and_noninstallable(tmp_path: Path) -> None:
    artifact = tmp_path / "dcentos-offline-analysis-cv1835-s19jpro.tar"
    _write_tar(
        artifact,
        [
            ("dcentos-offline-analysis-cv1835-s19jpro/ANALYSIS_MANIFEST.json", _analysis_manifest()),
            ("dcentos-offline-analysis-cv1835-s19jpro/rootfs-reference.cpio.gz", b"evidence"),
        ],
    )

    contract = inspect_archive_contract(artifact)

    assert contract is not None
    assert contract.package_type == "offline_analysis"
    assert contract.maturity == "not_implemented"
    assert contract.installable is False
    assert "non-installable" in (install_rejection(contract) or "")
    assert "Keep this artifact offline" in (web_upload_rejection(contract) or "")


@pytest.mark.parametrize(
    "override, expected",
    [
        ({"installable": True}, "installable false"),
        ({"package_type": "sysupgrade"}, "offline_analysis"),
        ({"product": "something-else"}, "DCENT_OS"),
    ],
)
def test_analysis_manifest_contradictions_fail_closed(
    tmp_path: Path, override: dict[str, object], expected: str
) -> None:
    artifact = tmp_path / "contradictory.tar"
    _write_tar(artifact, [("bundle/ANALYSIS_MANIFEST.json", _analysis_manifest(**override))])

    with pytest.raises(ArtifactInspectionError, match=expected):
        inspect_archive_contract(artifact)


def test_duplicate_or_mixed_artifact_manifests_fail_closed(tmp_path: Path) -> None:
    artifact = tmp_path / "ambiguous.tar"
    _write_tar(
        artifact,
        [
            ("a/ANALYSIS_MANIFEST.json", _analysis_manifest()),
            (
                "a/MANIFEST.json",
                json.dumps(
                    {"product": "DCENT_OS", "package_type": "sysupgrade", "board": "am1-s9"}
                ).encode(),
            ),
        ],
    )

    with pytest.raises(ArtifactInspectionError, match="ambiguous"):
        inspect_archive_contract(artifact)


def test_reserved_manifest_name_cannot_be_a_tar_symlink(tmp_path: Path) -> None:
    artifact = tmp_path / "manifest-symlink.tar"
    with tarfile.open(artifact, "w") as archive:
        info = tarfile.TarInfo("bundle/ANALYSIS_MANIFEST.json")
        info.type = tarfile.SYMTYPE
        info.linkname = "elsewhere.json"
        archive.addfile(info)

    with pytest.raises(ArtifactInspectionError, match="must be a regular file"):
        inspect_archive_contract(artifact)


def test_dcentos_sysupgrade_contract_remains_eligible_for_later_checks(tmp_path: Path) -> None:
    artifact = tmp_path / "sysupgrade.tar"
    _write_tar(
        artifact,
        [
            (
                "sysupgrade-am1-s9/MANIFEST.json",
                _sysupgrade_manifest(),
            )
        ],
    )

    contract = inspect_archive_contract(artifact)

    assert contract is not None
    assert contract.package_type == "sysupgrade"
    assert install_rejection(contract) is None
    assert web_upload_rejection(contract) is None


@pytest.mark.parametrize(
    "override, expected",
    [
        ({"manifest_profile": ""}, "legacy/non-authorizing"),
        ({"installable": False}, "installable false"),
        ({"artifact_maturity": ""}, "artifact_maturity"),
        ({"schema": 2}, "schema 1"),
        ({"board": ""}, "requires board and board_target"),
        ({"board": "am2-s19jpro"}, "must match exactly"),
    ],
)
def test_legacy_or_incomplete_sysupgrade_is_inspectable_but_not_authorizing(
    tmp_path: Path, override: dict[str, object], expected: str
) -> None:
    artifact = tmp_path / "legacy.tar"
    _write_tar(
        artifact,
        [("sysupgrade-am1-s9/MANIFEST.json", _sysupgrade_manifest(**override))],
    )

    contract = inspect_archive_contract(artifact)

    assert contract is not None
    assert expected in (install_rejection(contract) or "")


@pytest.mark.parametrize(
    ("canonical", "alias"),
    [
        ("package_type", "packageType"),
        ("artifact_maturity", "maturity"),
        ("board_target", "boardTarget"),
    ],
)
def test_authority_v1_aliases_are_inspectable_but_never_authorizing(
    tmp_path: Path,
    canonical: str,
    alias: str,
) -> None:
    manifest = json.loads(_sysupgrade_manifest())
    manifest[alias] = manifest.pop(canonical)
    artifact = tmp_path / f"alias-{alias}.tar"
    _write_tar(
        artifact,
        [("sysupgrade-am1-s9/MANIFEST.json", json.dumps(manifest).encode())],
    )

    contract = inspect_archive_contract(artifact)

    assert contract is not None
    assert contract.package_type == "sysupgrade"
    rejection = install_rejection(contract) or ""
    assert "exact canonical field" in rejection
    assert canonical in rejection


@pytest.mark.parametrize("version", [None, "", "   "])
def test_authority_v1_requires_exact_nonempty_version(
    tmp_path: Path,
    version: str | None,
) -> None:
    manifest = json.loads(_sysupgrade_manifest())
    if version is None:
        manifest.pop("version")
    else:
        manifest["version"] = version
    artifact = tmp_path / "missing-version.tar"
    _write_tar(
        artifact,
        [("sysupgrade-am1-s9/MANIFEST.json", json.dumps(manifest).encode())],
    )

    contract = inspect_archive_contract(artifact)

    assert contract is not None
    assert "version" in (install_rejection(contract) or "")


@pytest.mark.parametrize(
    "override",
    [
        {"manifest_profile": " dcentos.sysupgrade-authority/v1"},
        {"product": "DCENT_OS "},
        {"package_type": "SYSUPGRADE"},
        {"artifact_maturity": "EXPERIMENTAL"},
        {"board": " am1-s9", "board_target": " am1-s9"},
    ],
)
def test_authority_v1_does_not_normalize_policy_values(
    tmp_path: Path,
    override: dict[str, object],
) -> None:
    artifact = tmp_path / "normalized-authority.tar"
    _write_tar(
        artifact,
        [("sysupgrade-am1-s9/MANIFEST.json", _sysupgrade_manifest(**override))],
    )

    contract = inspect_archive_contract(artifact)

    assert contract is not None
    assert install_rejection(contract) is not None


@pytest.mark.parametrize("status", [None, "", " lab_signed", "lab_unsigned"])
def test_authority_v1_requires_exact_non_lab_unsigned_status(
    tmp_path: Path,
    status: str | None,
) -> None:
    manifest = json.loads(_sysupgrade_manifest())
    if status is None:
        manifest.pop("status")
    else:
        manifest["status"] = status
    artifact = tmp_path / "invalid-status.tar"
    _write_tar(
        artifact,
        [("sysupgrade-am1-s9/MANIFEST.json", json.dumps(manifest).encode())],
    )

    contract = inspect_archive_contract(artifact)

    assert contract is not None
    assert "status" in (install_rejection(contract) or "")


@pytest.mark.parametrize("missing_kind", ["kernel", "rootfs", "metadata", "verification_key"])
def test_authority_v1_requires_complete_write_relevant_payload_registry(
    tmp_path: Path,
    missing_kind: str,
) -> None:
    manifest = json.loads(_sysupgrade_manifest())
    manifest["payloads"].pop(missing_kind)
    artifact = tmp_path / "missing-payload.tar"
    _write_tar(
        artifact,
        [("sysupgrade-am1-s9/MANIFEST.json", json.dumps(manifest).encode())],
    )

    contract = inspect_archive_contract(artifact)

    assert contract is not None
    rejection = install_rejection(contract) or ""
    assert "requires payload kind" in rejection
    assert missing_kind in rejection


@pytest.mark.parametrize("nested", [False, True])
def test_manifest_duplicate_keys_are_rejected_recursively(
    tmp_path: Path,
    nested: bool,
) -> None:
    manifest = _sysupgrade_manifest(
        payloads={
            "kernel": {
                "path": "sysupgrade-am1-s9/kernel",
                "size": 1,
                "sha256": "00" * 32,
            }
        }
    ).decode()
    if nested:
        manifest = manifest.replace('"size": 1', '"size": 999, "size": 1')
        expected_key = "size"
    else:
        manifest = manifest.replace(
            '"board_target": "am1-s9"',
            '"board_target": "am2-s19j", "board_target": "am1-s9"',
        )
        expected_key = "board_target"
    artifact = tmp_path / "duplicate-key.tar"
    _write_tar(
        artifact,
        [("sysupgrade-am1-s9/MANIFEST.json", manifest.encode())],
    )

    with pytest.raises(ArtifactInspectionError, match=rf"duplicate object key '{expected_key}'"):
        inspect_archive_contract(artifact)


def test_unsigned_lab_profile_is_nonauthorizing_but_loadable_for_explicit_planning(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "unsigned-lab.tar"
    _write_tar(
        artifact,
        [
            ("sysupgrade-am1-s9/MANIFEST.json", _unsigned_lab_manifest()),
            ("sysupgrade-am1-s9/kernel", b"kernel"),
            ("sysupgrade-am1-s9/root", b"hsqsroot"),
            ("sysupgrade-am1-s9/METADATA", b"metadata"),
        ],
    )

    contract = inspect_archive_contract(artifact)
    assert contract is not None
    assert contract.is_unsigned_lab_planning_contract is True
    assert "does not carry persistent-install authority" in (install_rejection(contract) or "")

    package = InstallPackage.load(artifact)
    assert package.signature_status == "unsigned"
    assert package.manifest.status == "lab_unsigned"
    assert package.is_unsigned_lab_planning_package is True
    assert package.verified_source_archive_bytes() == artifact.read_bytes()
    assert package.validate() == []


@pytest.mark.parametrize(
    ("manifest_override", "extra_members", "expected"),
    [
        ({"status": "lab_signed"}, [], "status 'lab_unsigned'"),
        (
            {
                "payloads": {
                    "kernel": {
                        "path": "sysupgrade-am1-s9/kernel",
                        "size": 6,
                        "sha256": hashlib.sha256(b"kernel").hexdigest(),
                    },
                    "rootfs": {
                        "path": "sysupgrade-am1-s9/root",
                        "size": 8,
                        "sha256": hashlib.sha256(b"hsqsroot").hexdigest(),
                    },
                }
            },
            [],
            "payload kind 'metadata'",
        ),
        (
            {
                "payloads": {
                    "kernel": {
                        "path": "sysupgrade-am1-s9/kernel",
                        "size": 6,
                        "sha256": hashlib.sha256(b"kernel").hexdigest(),
                    },
                    "rootfs": {
                        "path": "sysupgrade-am1-s9/root",
                        "size": 8,
                        "sha256": hashlib.sha256(b"hsqsroot").hexdigest(),
                    },
                    "verification_key": {
                        "path": "sysupgrade-am1-s9/release_ed25519.pub",
                        "size": 3,
                        "sha256": hashlib.sha256(b"key").hexdigest(),
                    },
                }
            },
            [],
            "verification_key",
        ),
        ({}, [("sysupgrade-am1-s9/MANIFEST.sig", b"signature")], "forbids MANIFEST.sig"),
    ],
)
def test_unsigned_lab_planning_contract_rejects_authority_material_or_wrong_status(
    tmp_path: Path,
    manifest_override: dict[str, object],
    extra_members: list[tuple[str, bytes]],
    expected: str,
) -> None:
    artifact = tmp_path / "invalid-unsigned-lab.tar"
    _write_tar(
        artifact,
        [
            (
                "sysupgrade-am1-s9/MANIFEST.json",
                _unsigned_lab_manifest(**manifest_override),
            ),
            ("sysupgrade-am1-s9/kernel", b"kernel"),
            ("sysupgrade-am1-s9/root", b"hsqsroot"),
            ("sysupgrade-am1-s9/METADATA", b"metadata"),
            *extra_members,
        ],
    )

    with pytest.raises(NonInstallableArtifactError, match=expected):
        InstallPackage.load(artifact)


def test_unknown_vendor_archive_has_no_dcentos_contract(tmp_path: Path) -> None:
    artifact = tmp_path / "vendor.tar"
    _write_tar(artifact, [("firmware/update.bin", b"vendor")])

    assert inspect_archive_contract(artifact) is None


def test_manifestless_tar_is_not_an_install_package(tmp_path: Path) -> None:
    artifact = tmp_path / "vendor-rootfs.tar"
    _write_tar(artifact, [("rootfs.squashfs", b"hsqs" + b"x" * 64)])

    with pytest.raises(NonInstallableArtifactError, match="authoritative MANIFEST"):
        InstallPackage.load(artifact)


def test_foreign_product_manifest_is_not_a_dcentos_install_package() -> None:
    package = InstallPackage(
        rootfs=b"hsqs" + b"x" * 64,
        manifest_bytes=b"{}",
        manifest=PackageManifest(product="OtherOS", package_type="sysupgrade"),
    )

    assert any("product must be DCENT_OS" in error for error in package.validate())


def test_install_package_rejects_analysis_before_rootfs_fallback(tmp_path: Path) -> None:
    artifact = tmp_path / "analysis.tar"
    _write_tar(
        artifact,
        [
            ("bundle/ANALYSIS_MANIFEST.json", _analysis_manifest()),
            ("bundle/rootfs-reference.cpio.gz", b"not-an-install-rootfs"),
        ],
    )

    with pytest.raises(NonInstallableArtifactError, match="offline_analysis"):
        InstallPackage.load(artifact)


def test_loose_analysis_directory_uses_same_refusal(tmp_path: Path) -> None:
    (tmp_path / "ANALYSIS_MANIFEST.json").write_bytes(_analysis_manifest())

    contract = inspect_directory_contract(tmp_path)

    assert contract is not None
    assert contract.package_type == "offline_analysis"
    assert install_rejection(contract)


def test_parsed_tar_cannot_fall_through_to_raw_rootfs(tmp_path: Path) -> None:
    artifact = tmp_path / "ambiguous.blob"
    # A tar header begins with its first member name. Historically this made
    # the complete tar look like a squashfs when the name began with "hsqs".
    _write_tar(artifact, [("hsqs-attacker-controlled-name", b"not a rootfs")])

    with pytest.raises(NonInstallableArtifactError, match="authoritative MANIFEST"):
        InstallPackage.load(artifact)


def test_tar_named_squashfs_retains_noninstallable_contract(tmp_path: Path) -> None:
    artifact = tmp_path / "misleading.squashfs"
    _write_tar(
        artifact,
        [
            ("hsqs-first-member", b"padding"),
            ("bundle/ANALYSIS_MANIFEST.json", _analysis_manifest()),
        ],
    )

    with pytest.raises(NonInstallableArtifactError, match="offline_analysis"):
        InstallPackage.load(artifact)


def test_declared_tar_payload_path_cannot_fall_back_by_basename(tmp_path: Path) -> None:
    artifact = tmp_path / "missing-declared-root.tar"
    # Keep this loader-confinement test independent of the stricter authority-v1
    # schema. Authority manifests must use canonical flat payload paths, so a
    # legacy inspectable manifest is the only way to exercise this fallback path.
    manifest = json.dumps(
        {"payloads": {"rootfs": {"path": "expected/rootfs.squashfs"}}}
    ).encode()
    _write_tar(
        artifact,
        [
            ("bundle/MANIFEST.json", manifest),
            ("wrong/rootfs.squashfs", b"hsqs" + b"x" * 64),
        ],
    )

    with pytest.raises(ValueError, match="Manifest-declared rootfs is missing"):
        InstallPackage.load(artifact)


def test_loose_directory_manifest_path_cannot_escape_root(tmp_path: Path) -> None:
    package = tmp_path / "package"
    package.mkdir()
    outside = tmp_path / "outside.squashfs"
    outside.write_bytes(b"hsqs" + b"x" * 64)
    (package / "MANIFEST.json").write_text(
        json.dumps({"payloads": {"rootfs": {"path": "../outside.squashfs"}}}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Unsafe rootfs path"):
        InstallPackage.load(package)


def test_loose_directory_reads_a_confined_declared_payload(tmp_path: Path) -> None:
    package = tmp_path / "package"
    payload = package / "images" / "rootfs.squashfs"
    payload.parent.mkdir(parents=True)
    payload.write_bytes(b"hsqs" + b"x" * 64)
    (package / "MANIFEST.json").write_text(
        json.dumps(
            {"payloads": {"rootfs": {"path": "images/rootfs.squashfs"}}}
        ),
        encoding="utf-8",
    )

    loaded = InstallPackage.load(package)

    assert loaded.rootfs == payload.read_bytes()
    assert loaded.validate() == [
        "Install package manifest product must be DCENT_OS; found <missing>"
    ]
