from __future__ import annotations

import hashlib
import io
import json
import tarfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.cli.commands import package as package_command
from dcent_toolbox.core.artifact_contract import NonInstallableArtifactError
from dcent_toolbox.core.install_package import InstallPackage, MAX_ROOTFS_SIZE, UIMAGE_MAGIC
from dcent_toolbox.core.installer import (
    _materialize_target_sysupgrade_archive,
    _target_sysupgrade_package_sha256,
)


def _add_tar_bytes(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def _am3_sysupgrade_tar(path, *, authority_profile: bool = True) -> None:
    kernel = b"\x27\x05\x19\x56kernel"
    root = b"\x27\x05\x19\x56root"
    metadata = b"metadata"
    manifest = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-unsigned-lab/v1",
        "product": "DCENT_OS",
        "family": "antminer",
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": "experimental",
        "board_family": "am3",
        "board": "am3-s21",
        "board_target": "am3-s21",
        "version": "test",
        "status": "lab_unsigned",
        "target_side_sysupgrade": False,
        "payloads": {
            "kernel": {
                "path": "sysupgrade-am3-s21/kernel",
                "size": len(kernel),
                "sha256": hashlib.sha256(kernel).hexdigest(),
            },
            "rootfs": {
                "path": "sysupgrade-am3-s21/root",
                "size": len(root),
                "sha256": hashlib.sha256(root).hexdigest(),
            },
            "metadata": {
                "path": "sysupgrade-am3-s21/METADATA",
                "size": len(metadata),
                "sha256": hashlib.sha256(metadata).hexdigest(),
            },
        },
        "toolbox": {
            "install_mode": "host_driven_rootfs_window_lab",
            "target_side_sysupgrade": False,
        },
    }
    if not authority_profile:
        manifest.pop("manifest_profile")
        manifest.pop("installable")
        manifest.pop("artifact_maturity")

    with tarfile.open(path, "w") as tar:
        _add_tar_bytes(tar, "sysupgrade-am3-s21/MANIFEST.json", json.dumps(manifest).encode("utf-8"))
        _add_tar_bytes(tar, "sysupgrade-am3-s21/kernel", kernel)
        _add_tar_bytes(tar, "sysupgrade-am3-s21/root", root)
        _add_tar_bytes(tar, "sysupgrade-am3-s21/METADATA", metadata)


def _raw_public_key(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _signed_sysupgrade_tar(
    path,
    private_key: Ed25519PrivateKey,
    *,
    tamper_metadata: bool = False,
    foreign_signature: bool = False,
    foreign_key: bool = False,
    bitstream: bytes | None = None,
    undeclared_bitstream_name: str | None = None,
    artifact_maturity: str = "experimental",
    family: str = "antminer",
) -> None:
    prefix = "sysupgrade-am1-s9"
    kernel = b"\x27\x05\x19\x56kernel"
    root = b"hsqsroot"
    metadata = b"metadata"
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    manifest = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-authority/v1",
        "product": "DCENT_OS",
        "family": family,
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": artifact_maturity,
        "board": "am1-s9",
        "board_target": "am1-s9",
        "version": "0.20.1",
        "status": "release",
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
            "verification_key": {
                "path": f"{prefix}/release_ed25519.pub",
                "size": len(public_key),
                "sha256": hashlib.sha256(public_key).hexdigest(),
            },
        },
    }
    if bitstream is not None:
        manifest["payloads"]["bitstream"] = {
            "path": f"{prefix}/fpga_bitstream.bit",
            "size": len(bitstream),
            "sha256": hashlib.sha256(bitstream).hexdigest(),
        }
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
    signature = private_key.sign(manifest_bytes)
    with tarfile.open(path, "w") as tar:
        _add_tar_bytes(tar, f"{prefix}/MANIFEST.json", manifest_bytes)
        signature_prefix = "foreign" if foreign_signature else prefix
        key_prefix = "foreign" if foreign_key else prefix
        _add_tar_bytes(tar, f"{signature_prefix}/MANIFEST.sig", signature)
        _add_tar_bytes(tar, f"{key_prefix}/release_ed25519.pub", public_key)
        _add_tar_bytes(tar, f"{prefix}/kernel", kernel)
        _add_tar_bytes(tar, f"{prefix}/root", root)
        if bitstream is not None:
            _add_tar_bytes(tar, f"{prefix}/fpga_bitstream.bit", bitstream)
        if undeclared_bitstream_name is not None:
            _add_tar_bytes(tar, f"{prefix}/{undeclared_bitstream_name}", b"undeclared")
        _add_tar_bytes(
            tar,
            f"{prefix}/METADATA",
            b"tampered" if tamper_metadata else metadata,
        )


def _am3_bb_sdcard_tar(path) -> None:
    with tarfile.open(path, "w") as tar:
        _add_tar_bytes(tar, "dcentos-am3-bb-s19jpro-sdcard/uramdisk.image.gz", b"cpio")
        _add_tar_bytes(tar, "dcentos-am3-bb-s19jpro-sdcard/rootfs.ext2", b"ext2")
        _add_tar_bytes(tar, "dcentos-am3-bb-s19jpro-sdcard/README.txt", b"AM3-BB SD payload")


def _dcentaxe_current_package(tmp_path):
    board_target = "bitaxe-gamma"
    device_model = "gamma"
    prefix = f"dcentaxe-{board_target}-0.3.0"
    factory = tmp_path / f"{prefix}-factory.bin"
    update = tmp_path / f"{prefix}-update.bin"
    manifest = tmp_path / f"{prefix}-manifest.json"
    bootloader = b"\xE9\x01" + b"B" * 4094
    partition_table = b"P" * 3072
    ota_data = b"O" * 8192
    update_bytes = b"\xE9\x01" + b"U" * 65534
    factory_bytes = bytearray(b"\xff" * (0x20000 + len(update_bytes)))
    slices = {
        "bootloader": (0x0, bootloader),
        "partition-table": (0x8000, partition_table),
        "ota-data-initial": (0xF000, ota_data),
        "update": (0x20000, update_bytes),
    }
    for offset, data in slices.values():
        factory_bytes[offset : offset + len(data)] = data
    factory.write_bytes(factory_bytes)
    update.write_bytes(update_bytes)
    factory_sha = hashlib.sha256(factory.read_bytes()).hexdigest()
    update_sha = hashlib.sha256(update.read_bytes()).hexdigest()
    manifest.write_text(
        json.dumps(
            {
                "schema": 1,
                "product": "DCENT_axe",
                "family": "bitaxe",
                "packageType": "esp32-factory-and-ota-bundle",
                "boardTarget": board_target,
                "deviceModel": device_model,
                "version": "0.3.0",
                "ota": {
                    "appPartition": "ota_0",
                    "slotSize": 3145728,
                    "updateFitsSlot": True,
                },
                "factorySha256": factory_sha,
                "factoryFlashMap": [
                    {
                        "name": name,
                        "offset": offset,
                        "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
                    for name, (offset, data) in slices.items()
                ],
                "payloads": [
                    {
                        "name": "factory",
                        "path": factory.name,
                        "size": factory.stat().st_size,
                        "sha256": factory_sha,
                    },
                    {
                        "name": "update",
                        "path": update.name,
                        "size": update.stat().st_size,
                        "sha256": update_sha,
                    },
                    {"name": "manifest", "path": manifest.name, "size": None, "sha256": None},
                ],
            }
        ),
        encoding="utf-8",
    )
    return manifest


def test_install_package_loads_host_driven_am3_contract(tmp_path):
    package_path = tmp_path / "dcentos-sysupgrade-am3-s21.tar"
    _am3_sysupgrade_tar(package_path)

    package = InstallPackage.load(package_path)

    assert package.manifest.target_side_sysupgrade is False
    assert package.manifest.toolbox_install_mode == "host_driven_rootfs_window_lab"
    assert package.manifest.toolbox_target_side_sysupgrade is False


def test_package_inspect_reports_host_driven_am3_contract(tmp_path):
    package_path = tmp_path / "dcentos-sysupgrade-am3-s21.tar"
    _am3_sysupgrade_tar(package_path)

    result = package_command.inspect_package(package_path)

    assert result["valid"] is False
    assert result["target_side_sysupgrade"] is False
    assert result["toolbox_install_mode"] == "host_driven_rootfs_window_lab"
    assert result["toolbox_target_side_sysupgrade"] is False
    assert result["next_step_state"] == "blocked_local_invalid"
    assert "does not carry persistent-install authority" in result["detail"]

    csv_text = package_command._format_csv(result)
    assert "target_side_sysupgrade" in csv_text
    assert "host_driven_rootfs_window_lab" in csv_text


def test_package_inspect_blocks_legacy_sysupgrade_from_target_preflight(tmp_path):
    package_path = tmp_path / "dcentos-sysupgrade-am3-s21.tar"
    _am3_sysupgrade_tar(package_path, authority_profile=False)

    result = package_command.inspect_package(package_path)

    assert result["valid"] is False
    assert result["installable"] is None
    assert result["manifest_profile"] == ""
    assert result["next_step_state"] == "blocked_local_invalid"
    assert "Mutation authority rejected" in result["detail"]


def test_package_inspect_trusts_signature_only_when_key_matches_configured_pin(
    tmp_path,
    monkeypatch,
):
    private_key = Ed25519PrivateKey.generate()
    package_path = tmp_path / "trusted-sysupgrade.tar"
    _signed_sysupgrade_tar(package_path, private_key)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(private_key).hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)

    result = package_command.inspect_package(package_path)
    loaded = InstallPackage.load(package_path)

    assert result["valid"] is True
    assert result["signature_status"] == "signed"
    assert result["next_step_state"] == "local_ok_target_preflight_required"
    assert "configured D-Central release authority" in result["detail"]
    assert loaded.signature_status == "signed"
    assert loaded.validate() == []


def test_target_sysupgrade_retains_hashes_and_materializes_exact_tar_bytes(
    tmp_path,
    monkeypatch,
):
    private_key = Ed25519PrivateKey.generate()
    package_path = tmp_path / "exact-source-sysupgrade.tar"
    _signed_sysupgrade_tar(package_path, private_key)
    original_archive = package_path.read_bytes()
    original_sha256 = hashlib.sha256(original_archive).hexdigest()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(private_key).hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)

    loaded = InstallPackage.load(package_path)
    # A later filesystem mutation cannot change the bounded snapshot accepted
    # by the loader and bound into restore evidence by the planner.
    package_path.write_bytes(b"replaced-after-load")
    materialized_path = tmp_path / "materialized.tar"

    assert loaded.verified_source_archive_bytes() == original_archive
    assert loaded.source_archive_sha256 == original_sha256
    assert _target_sysupgrade_package_sha256(loaded) == original_sha256
    assert _materialize_target_sysupgrade_archive(loaded, materialized_path) == original_sha256
    assert materialized_path.read_bytes() == original_archive
    assert materialized_path.read_bytes() != loaded.rootfs


@pytest.mark.parametrize("member_name", ["fpga.bin", "fpga_bitstream.bit"])
def test_strict_sysupgrade_rejects_undeclared_bitstream_fallback(
    tmp_path,
    monkeypatch,
    member_name,
):
    private_key = Ed25519PrivateKey.generate()
    package_path = tmp_path / f"undeclared-{member_name}.tar"
    _signed_sysupgrade_tar(
        package_path,
        private_key,
        undeclared_bitstream_name=member_name,
    )
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(private_key).hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)

    with pytest.raises(NonInstallableArtifactError, match="undeclared FPGA/bitstream"):
        InstallPackage.load(package_path)


def test_authority_profile_rejects_production_maturity(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    package_path = tmp_path / "production-maturity-sysupgrade.tar"
    _signed_sysupgrade_tar(
        package_path,
        private_key,
        artifact_maturity="production",
    )
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(private_key).hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)

    result = package_command.inspect_package(package_path)
    assert result["valid"] is False
    assert "must be exactly 'experimental'" in result["detail"]
    with pytest.raises(NonInstallableArtifactError, match="exactly 'experimental'"):
        InstallPackage.load(package_path)


def test_authority_profile_without_usable_trusted_pin_is_not_valid(
    tmp_path,
    monkeypatch,
):
    private_key = Ed25519PrivateKey.generate()
    package_path = tmp_path / "unverifiable-authority.tar"
    _signed_sysupgrade_tar(package_path, private_key)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", "00")
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)

    result = package_command.inspect_package(package_path)

    assert result["valid"] is False
    assert result["signature_status"] == "unverifiable"
    assert result["next_step_state"] == "blocked_local_invalid"
    assert "not verified by the configured release key" in result["detail"]


def test_authority_profile_does_not_hardcode_antminer_family(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    package_path = tmp_path / "future-family-sysupgrade.tar"
    _signed_sysupgrade_tar(package_path, private_key, family="future-open-miner")
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(private_key).hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)

    result = package_command.inspect_package(package_path)

    assert result["valid"] is True
    assert result["family"] == "future-open-miner"


def test_install_package_preserves_typed_bitstream_payload(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    bitstream = b"typed-fpga-bitstream"
    package_path = tmp_path / "trusted-sysupgrade-bitstream.tar"
    _signed_sysupgrade_tar(package_path, private_key, bitstream=bitstream)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(private_key).hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)

    loaded = InstallPackage.load(package_path)

    assert loaded.manifest.payload_paths["fpga"] == "sysupgrade-am1-s9/fpga_bitstream.bit"
    assert loaded.fpga == bitstream
    assert loaded.validate() == []


@pytest.mark.parametrize(
    ("foreign_signature", "foreign_key", "expected"),
    [
        (True, False, "MANIFEST.sig must be the canonical archive member"),
        (False, True, "release public key must be the canonical archive member"),
    ],
)
def test_install_package_rejects_authority_material_from_foreign_directory(
    tmp_path,
    monkeypatch,
    foreign_signature,
    foreign_key,
    expected,
):
    private_key = Ed25519PrivateKey.generate()
    package_path = tmp_path / "foreign-authority-material.tar"
    _signed_sysupgrade_tar(
        package_path,
        private_key,
        foreign_signature=foreign_signature,
        foreign_key=foreign_key,
    )
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(private_key).hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)

    with pytest.raises(NonInstallableArtifactError, match=expected):
        InstallPackage.load(package_path)


def test_package_inspect_rejects_attacker_self_signed_embedded_key(
    tmp_path,
    monkeypatch,
):
    authority_key = Ed25519PrivateKey.generate()
    attacker_key = Ed25519PrivateKey.generate()
    package_path = tmp_path / "attacker-self-signed.tar"
    _signed_sysupgrade_tar(package_path, attacker_key)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(authority_key).hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)

    result = package_command.inspect_package(package_path)

    assert result["valid"] is False
    assert result["signature_status"] == "invalid"
    assert result["next_step_state"] == "blocked_local_invalid"
    assert "self-certifying package rejected" in result["detail"]


def test_package_inspect_rejects_signed_metadata_payload_tamper(
    tmp_path,
    monkeypatch,
):
    private_key = Ed25519PrivateKey.generate()
    package_path = tmp_path / "metadata-tampered.tar"
    _signed_sysupgrade_tar(package_path, private_key, tamper_metadata=True)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(private_key).hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)

    result = package_command.inspect_package(package_path)

    assert result["valid"] is False
    assert result["signature_status"] == "signed"
    assert result["next_step_state"] == "blocked_local_invalid"
    assert "Payload metadata sha256 status is mismatch" in result["detail"]


def test_install_package_rootfs_limit_matches_am3_rootfs_window():
    package = InstallPackage(rootfs=UIMAGE_MAGIC + (b"\x00" * (MAX_ROOTFS_SIZE - 4)))
    assert package.validate() == []

    oversize = InstallPackage(rootfs=UIMAGE_MAGIC + (b"\x00" * (MAX_ROOTFS_SIZE - 3)))
    assert any("Rootfs too large" in err for err in oversize.validate())


def test_package_inspect_accepts_am3_bb_sdcard_payload_tar(tmp_path):
    package_path = tmp_path / "dcentos-am3-bb-sdcard.tar"
    _am3_bb_sdcard_tar(package_path)

    result = package_command.inspect_package(package_path)

    assert result["valid"] is True
    assert result["package_family"] == "DCENT_OS_AM3_BB_SDCARD"
    assert result["package_type"] == "sdcard_payload"
    assert result["board_family"] == "am3-bb"
    assert result["board_target"] == "am3-bb-s19jpro"
    assert result["device_contact"] == "none"
    assert result["next_step_state"] == "local_ok_boot_artifacts_pending"
    assert "not a standalone bootable SD image" in result["detail"]


def test_package_inspect_uses_dcentaxe_package_proof(tmp_path):
    manifest = _dcentaxe_current_package(tmp_path)

    result = package_command.inspect_package(manifest)

    assert result["valid"] is True
    assert result["package_family"] == "DCENT_axe"
    assert result["board_target"] == "bitaxe-gamma"
    assert result["device_model"] == "gamma"
    assert result["factory_flash_map_status"] == "verified"
    assert result["signature_status"] == "unsigned"
    assert "factoryFlashMap verified" in result["detail"]


def test_package_inspect_wrapper_consumes_real_json(tmp_path):
    """CE-368: the TUI wrapper consumes the REAL flat inspect JSON end-to-end
    (no mock) — previously a placeholder that returned ok=False for every
    inspection because it keyed on the wrong envelope shape."""
    import asyncio

    from dcent_toolbox.tui.tools import run_tool

    manifest = _dcentaxe_current_package(tmp_path)
    result = asyncio.run(run_tool("package-inspect", [], {"path": str(manifest)}))
    assert result.ok is True                      # was False (placeholder)
    assert result.proof_ladder_state == "local_artifact_only"
    assert result.device_contact == "none"
    assert result.rows and result.rows[0]["board_target"] == "bitaxe-gamma"
    assert result.rows[0]["signature_status"] == "unsigned"


def test_package_inspect_wrapper_fails_closed_on_invalid(tmp_path):
    """CE-368: an unreadable/invalid package fails closed to ok=False."""
    import asyncio

    from dcent_toolbox.tui.tools import run_tool

    bad = tmp_path / "junk.json"
    bad.write_text("{}", encoding="utf-8")
    result = asyncio.run(run_tool("package-inspect", [], {"path": str(bad)}))
    assert result.ok is False
