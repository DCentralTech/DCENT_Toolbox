from __future__ import annotations

import argparse
import asyncio
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.cli.commands import package as package_command
from dcent_toolbox.cli.commands import ota
from dcent_toolbox.core import published_sysupgrade_stage as stage
from dcent_toolbox.core.artifact_contract import NonInstallableArtifactError
from dcent_toolbox.core.artifact_fetch import inspect_located_artifact
from dcent_toolbox.core.artifact_locator import locate_signed_artifact_from_mapping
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
    board_target: str = "am1-s9",
    installable: bool = True,
    first_install_only: bool = False,
    version: str = "0.20.1",
) -> None:
    prefix = f"sysupgrade-{board_target}"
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
        "installable": installable,
        "artifact_maturity": artifact_maturity,
        "board": board_target,
        "board_target": board_target,
        "version": version,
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
    if not installable:
        manifest["toolbox"] = {"install_mode": "package_only_denied", "target_side_sysupgrade": False}
        manifest["target_side_sysupgrade"] = False
    elif first_install_only:
        manifest["toolbox"] = {"install_mode": "first_install_only", "update_command": None}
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


def test_published_pair_uses_exact_signed_snapshot_in_normal_offline_paths(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(key).hex())
    archive = tmp_path / "DCENTOS_AML3_S21_beta20261002.tar"
    companion = archive.with_suffix(".tar.sig")
    _signed_sysupgrade_tar(archive, key, board_target="am3-s21")
    original = archive.read_bytes()
    companion.write_bytes(key.sign(original))
    sibling = tmp_path / "DCENTOS_AML3_S21Pro_beta20261002.tar"
    _signed_sysupgrade_tar(sibling, key, board_target="am3-s21pro")
    sibling.with_suffix(".tar.sig").write_bytes(key.sign(sibling.read_bytes()))

    located = locate_signed_artifact_from_mapping({"board_target": "amlogic-s21"}, search_roots=[tmp_path])
    assert located.status == "found" and {match["filename"] for match in located.matches} == {archive.name}
    inspected = inspect_located_artifact(located)
    assert inspected.inspect_ok and inspected.archive_signature_status == inspected.signature_status == "signed"
    loaded = InstallPackage.load(archive)
    assert not loaded.validate() and loaded.verified_source_archive_bytes() == original
    report = package_command.inspect_package(archive)
    assert report["valid"] and report["archive_signature_status"] == report["signature_status"] == "signed"
    assert report["archive_sha256"] == hashlib.sha256(original).hexdigest()
    assert report["device_contact"] == "none"

    companion.write_bytes(b"\0" * 64)
    assert inspect_located_artifact(located).status == "archive_signature_invalid"
    assert package_command.inspect_package(archive)["archive_signature_status"] == "invalid"
    with pytest.raises(ValueError, match="failed detached verification"):
        InstallPackage.load(archive)
    companion.unlink()
    assert inspect_located_artifact(located).status == "archive_signature_invalid"
    report = package_command.inspect_package(archive)
    assert not report["valid"]
    assert report["archive_signature_status"] == "invalid" and companion.name in report["detail"]
    with pytest.raises(ValueError, match="signature is missing"):
        InstallPackage.load(archive)

    companion.write_bytes(key.sign(original))
    assert package_command.inspect_package(archive)["valid"]
    assert InstallPackage.load(archive).validate() == []


def test_release_0110_s9_versioned_download_requires_exact_detached_pair(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(key).hex())
    archive = tmp_path / "DCENTOS_XIL1_S9_v0.11.0.tar"
    _signed_sysupgrade_tar(archive, key, board_target="am1-s9", version="0.11.0")
    companion = archive.with_suffix(".tar.sig")
    companion.write_bytes(key.sign(archive.read_bytes()))
    located = locate_signed_artifact_from_mapping({"board_target": "am1-s9"}, search_roots=[tmp_path])
    assert located.status == "found" and {m["filename"] for m in located.matches} == {archive.name}
    result = package_command.inspect_package(archive)
    assert result["valid"] and result["archive_signature_status"] == result["signature_status"] == "signed"
    companion.write_bytes(bytes(64))
    assert inspect_located_artifact(located).status == "archive_signature_invalid"
    companion.unlink()
    assert not package_command.inspect_package(archive)["valid"]


def test_dcentos_result_surfaces_authority_rejection_over_runtime_only(tmp_path):
    """FU-129: an explicit authority rejection overrides verified_runtime_only."""
    data = {
        "product": "DCENT_OS",
        "package_type": "sysupgrade",
        "manifest_profile": "dcentos.sysupgrade-authority/v1",
        "schema": 1,
        "version": "0.11.0",
        "status": "release",
        "artifact_maturity": "experimental",
        "installable": False,
        "board": "am1-s9",
        "board_target": "am1-s9",
        "target_side_sysupgrade": False,
        "toolbox": {
            "target_side_sysupgrade": False,
            "install_mode": "package_only_denied",
            "install_command": None,
            "update_command": None,
            "upload_endpoint": None,
            "board_target_header": None,
        },
    }
    payloads = [
        {"name": name, "sha_status": "ok", "size_status": "ok"}
        for name in ("kernel", "rootfs", "metadata", "verification_key")
    ]
    rejected = package_command._dcentos_result(
        input_path=tmp_path / "pkg.tar",
        manifest_path=Path("sysupgrade-am1-s9/MANIFEST.json"),
        data=data,
        prefix="sysupgrade-am1-s9",
        payloads=payloads,
        signature_status="signed",
        signature_detail="Signed with trusted release key.",
        authority_rejection="contract field board_family violates authority-v1",
    )
    assert rejected["valid"] is False
    assert rejected["validity"] == "invalid"
    assert rejected["next_step_state"] == "blocked_local_invalid"
    assert "contract field board_family violates authority-v1" in rejected["detail"]

    ok_runtime = package_command._dcentos_result(
        input_path=tmp_path / "pkg.tar",
        manifest_path=Path("sysupgrade-am1-s9/MANIFEST.json"),
        data=data,
        prefix="sysupgrade-am1-s9",
        payloads=payloads,
        signature_status="signed",
        signature_detail="Signed with trusted release key.",
        authority_rejection="artifact manifest explicitly declares installable false",
    )
    assert ok_runtime["valid"] is False
    assert ok_runtime["validity"] == "valid_noninstallable"
    assert ok_runtime["next_step_state"] == "verified_runtime_only"


@pytest.fixture
def published_stage_pair(tmp_path, monkeypatch):
    if not stage.ordinary._backend_available():
        pytest.skip("Linux anchored-file backend required")
    tmp_path.chmod(0o700)
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(key).hex())
    source = tmp_path / "DCENTOS_AML3_S21_beta20261002.tar"
    _signed_sysupgrade_tar(source, key, board_target="am3-s21")
    signature = source.with_suffix(".tar.sig")
    signature.write_bytes(key.sign(source.read_bytes()))
    return source, signature


def test_stage_published_pair_preserves_exact_names_and_toolbox_handoff(tmp_path, published_stage_pair):
    source, signature = published_stage_pair
    output = tmp_path / "staged"
    observed = stage.stage_published_sysupgrade(source.parent, output, board_target="am3-s21")

    assert observed["state"] == "published_sysupgrade_pair_staged"
    assert observed["device_contact"] == "none"
    assert observed["full_output_readback"] and observed["output_synced"]
    assert {item.name for item in output.iterdir()} == {source.name, signature.name}
    assert (output / source.name).read_bytes() == source.read_bytes()
    assert (output / signature.name).read_bytes() == signature.read_bytes()
    assert InstallPackage.load(output, release_board_target="am3-s21").validate() == []


def test_stage_published_zip_preserves_signed_pair_and_resumes_exact_prefix(tmp_path, published_stage_pair):
    source, signature = published_stage_pair
    transfer = tmp_path / "transfer.zip"
    with ZipFile(transfer, "w", compression=ZIP_DEFLATED) as bundle:
        for item in (source, signature):
            bundle.write(item, item.name)

    output = tmp_path / "staged"
    args = {"board_target": "amlogic-s21"}
    report = stage.stage_published_sysupgrade(transfer, output, **args)
    assert report["source_zip"] == {
        "path": str(transfer), "bytes": transfer.stat().st_size,
        "sha256": hashlib.sha256(transfer.read_bytes()).hexdigest(),
        "archive_member": source.name, "signature_member": signature.name,
    }
    assert report["full_output_readback"] and not report["persistent_install_authorized"]
    assert Path(report["archive"]).read_bytes() == source.read_bytes()
    assert Path(report["signature"]).read_bytes() == signature.read_bytes()
    assert InstallPackage.load(output, release_board_target="am3-s21").validate() == []

    staged_archive = output / source.name
    inode = staged_archive.stat().st_ino
    with staged_archive.open("r+b") as stream:
        stream.truncate(127)
    result = stage.stage_published_sysupgrade(
        transfer, output, **args, resume=True,
        expected_archive_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    )
    assert result["state"] == "published_sysupgrade_pair_resumed"
    assert staged_archive.stat().st_ino == inode
    assert staged_archive.read_bytes() == source.read_bytes()


def _fleet_zip_args(transfer, *options):
    parser = argparse.ArgumentParser()
    ota.register(parser.add_subparsers(required=True))
    args = parser.parse_args(["ota", "update-fleet", "192.0.2.1", "--package", str(transfer), *options])
    args.output_format = "json"
    return args


@pytest.mark.parametrize(("options", "expected_exit", "state", "detail", "staged"), (
    (("--release-board-target", "amlogic-s21", "--dry-run"), None, "dry_run_ready", "transport.zip", True),
    (("--release-board-target", "am3-s21"), None, "confirmation_required", "transport.zip", True),
    (("--release-board-target", "am3-s21pro", "--yes"), 2, "blocked", "filename does not match", True),
    (("--dry-run",), 2, "blocked", "requires --release-board-target BOARD", False),
))
def test_normal_fleet_zip_intake_is_local_and_cleans_every_preflight_path(
    tmp_path, published_stage_pair, monkeypatch, capsys, options, expected_exit, state, detail, staged,
):
    source, signature = published_stage_pair
    transfer = tmp_path / "transport.zip"
    with ZipFile(transfer, "w", compression=ZIP_DEFLATED) as bundle:
        for item in (source, signature):
            bundle.write(item, item.name)
    directories = []

    def make_output(prefix):
        context = TemporaryDirectory(prefix=prefix, dir=tmp_path)
        directories.append(Path(context.name))
        return context

    monkeypatch.setattr(ota, "TemporaryDirectory", make_output)
    monkeypatch.setattr(ota, "_run_fleet_ota", lambda *args, **kwargs: pytest.fail("unexpected fleet execution"))
    assert ota.run_update_fleet(_fleet_zip_args(transfer, *options)) == expected_exit
    row, = json.loads(capsys.readouterr().out)["results"]
    assert row["ota_state"] == state and detail in row["detail"]
    assert bool(directories) is staged and not any(directory.exists() for directory in directories)


def test_fleet_ota_keeps_signed_tar_intake_when_suffix_is_zip(tmp_path, published_stage_pair, monkeypatch, capsys):
    source, _ = published_stage_pair
    generic = tmp_path / "local-sysupgrade.zip"
    generic.write_bytes(source.read_bytes())
    monkeypatch.setattr(ota, "TemporaryDirectory", lambda **kwargs: pytest.fail("a TAR needs no ZIP staging"))
    assert ota.run_update_fleet(_fleet_zip_args(generic, "--dry-run")) is None
    row, = json.loads(capsys.readouterr().out)["results"]
    assert row["ota_state"] == "dry_run_ready" and row["signature_status"] == "signed"


@pytest.mark.parametrize("execution", ("success", "error", "first_install_only"))
def test_fleet_zip_holds_staging_through_awaits_and_materializes_exact_ab_tar(
    tmp_path, monkeypatch, capsys, execution,
):
    if not stage.ordinary._backend_available():
        pytest.skip("Linux anchored-file backend required")
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(key).hex())
    source = tmp_path / "DCENTOS_XIL1_S9_beta20261002.tar"
    _signed_sysupgrade_tar(source, key, first_install_only=execution == "first_install_only")
    original = source.read_bytes()
    transfer = tmp_path / "transport.zip"
    with ZipFile(transfer, "w") as bundle:
        bundle.writestr(source.name, original)
        bundle.writestr(source.name + ".sig", key.sign(original))
    phases = []
    paths = []

    async def planner(miner, package, **kwargs):
        staged = Path(package.source_path)
        paths.append(staged)
        await asyncio.sleep(0)
        assert staged.name == source.name and staged.parent.stat().st_mode & 0o777 == 0o700
        assert staged.read_bytes() == original and staged.with_suffix(".tar.sig").read_bytes() == key.sign(original)
        phases.append("plan")
        return SimpleNamespace(planner_outcome="supported", method="target_sysupgrade", is_blocked=False)

    async def probe(miner):
        await asyncio.sleep(0)
        assert paths[0].is_file()
        phases.append("ladder")
        return ota.LADDER_POSTURE_PRESENT

    async def executor(miner, plan, package, **kwargs):
        await asyncio.sleep(0)
        assert paths[0].read_bytes() == original
        # Execution uses the already-authenticated snapshot even if a path changes.
        paths[0].write_bytes(b"changed after load")
        materialized = tmp_path / "materialized.tar"
        assert _materialize_target_sysupgrade_archive(package, materialized) == hashlib.sha256(original).hexdigest()
        assert materialized.read_bytes() == original
        phases.append("execute")
        if execution == "error":
            raise RuntimeError("fixture writer failure")
        return SimpleNamespace(success=True, post_verify="A/B sysupgrade verified")

    async def observe(miner):
        await asyncio.sleep(0)
        assert paths[0].is_file()
        phases.append("observe")
        return {}

    args = _fleet_zip_args(transfer, "--release-board-target", "am1-s9", "--yes")
    args._create_plan_fn, args._ladder_probe_fn = planner, probe
    args._execute_install_fn, args._observe_fn = executor, observe
    expected_exit = 2 if execution == "first_install_only" else None
    assert ota.run_update_fleet(args) == expected_exit
    row, = json.loads(capsys.readouterr().out)["results"]
    if execution == "first_install_only":
        assert row["signature_status"] == "signed" and "first_install_only" in row["detail"]
        assert row["ota_state"] == "blocked" and not phases
    else:
        expected = ["plan", "ladder", "execute", "observe"] if execution == "success" else ["plan", "ladder", "execute"]
        assert phases == expected
        assert row["ota_state"] == ("flash_verified" if execution == "success" else "failed")
        assert not paths[0].parent.parent.exists()


@pytest.mark.parametrize(("control", "message"), (
    ("board", "filename does not match"),
    ("signature", "failed detached verification"),
    ("crossed_name", "filename differs from its signed board_target"),
    ("nested", "plain regular files"),
    ("extra", "exactly two members"),
    ("symlink", "plain regular files"),
))
def test_stage_published_zip_refuses_invalid_input_without_output(tmp_path, published_stage_pair, control, message):
    source, signature = published_stage_pair
    transfer = tmp_path / "transfer.zip"
    member = source.name.replace("S21_", "S21Pro_") if control == "crossed_name" else source.name
    target = "am3-s21pro" if control in {"board", "crossed_name"} else "am3-s21"
    with ZipFile(transfer, "w") as bundle:
        bundle.writestr(f"folder/{member}" if control == "nested" else member, source.read_bytes())
        signature_info = ZipInfo(member + ".sig")
        if control == "symlink":
            signature_info.create_system = 3
            signature_info.external_attr = 0o120777 << 16
        bundle.writestr(signature_info, b"x" * 64 if control == "signature" else signature.read_bytes())
        if control == "extra":
            bundle.writestr("ignored.txt", "extra")

    output = tmp_path / "staged"
    with pytest.raises(stage.ordinary.CopyError, match=message):
        stage.stage_published_sysupgrade(transfer, output, board_target=target)
    assert not output.exists()


def test_stage_published_pair_refuses_truncated_signature_without_output(tmp_path, published_stage_pair):
    source, signature = published_stage_pair
    signature.write_bytes(signature.read_bytes()[:-1])
    output = tmp_path / "staged"
    with pytest.raises(stage.ordinary.CopyError, match="raw Ed25519 signature"):
        stage.stage_published_sysupgrade(source, output, board_target="am3-s21")
    assert not output.exists()


def test_stage_published_pair_writes_verified_companion_before_archive(tmp_path, published_stage_pair, monkeypatch):
    source, signature = published_stage_pair
    output = tmp_path / "staged"
    write = stage.ordinary._write

    def failed_archive(directory, name, chunks):
        if name == source.name:
            assert (output / signature.name).read_bytes() == signature.read_bytes()
            raise OSError("fixture archive write interrupted")
        write(directory, name, chunks)

    monkeypatch.setattr(stage.ordinary, "_write", failed_archive)
    with pytest.raises(stage.ordinary.CopyError, match="archive write interrupted") as failure:
        stage.stage_published_sysupgrade(source, output, board_target="am3-s21")
    assert failure.value.outcome["partial_output_preserved"]
    assert not failure.value.outcome["full_output_readback"]
    assert {item.name for item in output.iterdir()} == {signature.name}


def test_stage_published_pair_rechecks_named_output_after_sync(tmp_path, published_stage_pair, monkeypatch):
    source, _ = published_stage_pair
    output = tmp_path / "staged"
    sync = os.fsync

    def changed_at_sync(fd):
        if output.exists() and os.path.samestat(os.fstat(fd), output.stat()):
            archive = output / source.name
            changed = bytearray(archive.read_bytes())
            changed[-1] ^= 1
            archive.write_bytes(changed)
        sync(fd)

    monkeypatch.setattr(stage.ordinary.os, "fsync", changed_at_sync)
    with pytest.raises(stage.ordinary.CopyError, match="identity changed") as failure:
        stage.stage_published_sysupgrade(source, output, board_target="am3-s21")
    assert failure.value.outcome["partial_output_preserved"]
    assert not failure.value.outcome["output_synced"]


def _write_published_prefix(directory, source, data):
    path = directory / source.name
    path.write_bytes(data)
    path.chmod(0o600)
    return path


@pytest.mark.parametrize("signature_bytes, archive_bytes", [(None, None), (0, None), (13, None), (64, None),
                                                            (64, 0), (64, 512), (64, -1)])
def test_stage_published_resumes_only_verified_prefixes(tmp_path, published_stage_pair, signature_bytes, archive_bytes):
    source, signature = published_stage_pair
    output = tmp_path / "staged"
    output.mkdir(mode=0o700)
    actual = {source: source.read_bytes(), signature: signature.read_bytes()}
    snapshots = {}
    for item, count in ((source, archive_bytes), (signature, signature_bytes)):
        if count is not None:
            path = _write_published_prefix(output, item, actual[item] if count < 0 else actual[item][:count])
            snapshots[path] = path.stat()

    with pytest.raises(stage.ordinary.CopyError, match="new published OTA staging directory"):
        stage.stage_published_sysupgrade(source, output, board_target="am3-s21")
    report = stage.stage_published_sysupgrade(source, output, board_target="am3-s21", resume=True,
                                              expected_archive_sha256=hashlib.sha256(actual[source]).hexdigest())
    assert report["state"] == "published_sysupgrade_pair_resumed"
    assert report["existing_output_reused"] and not report["output_created"]
    assert report["full_output_readback"] and report["output_synced"]
    assert report["device_contact"] == "none" and report["persistent_install_authorized"] is False
    for item, data in actual.items():
        assert item.read_bytes() == (output / item.name).read_bytes() == data
    for path, before in snapshots.items():
        assert os.path.samestat(before, path.stat())
        if before.st_size == path.stat().st_size:
            assert before.st_mtime_ns == path.stat().st_mtime_ns


@pytest.mark.parametrize("conflict,reason", [
    ("signature-byte", "authenticated prefix"), ("archive-byte", "authenticated prefix"),
    ("unrelated-name", "Unexpected existing OTA staging filenames"),
    ("missing-signature", "complete authenticated detached signature"),
    ("partial-signature-with-archive", "complete authenticated detached signature"),
    ("missing-pin", "archive SHA-256 is required"), ("wrong-pin", "differs from the supplied pin"),
])
def test_stage_published_resume_rejects_inconsistent_existing_output(
    tmp_path, published_stage_pair, conflict, reason,
):
    source, signature = published_stage_pair
    output = tmp_path / "staged"
    output.mkdir(mode=0o700)
    sig, archive = signature.read_bytes(), source.read_bytes()
    expected = hashlib.sha256(archive).hexdigest()
    partial = archive[:512]
    if conflict != "missing-signature":
        if conflict == "signature-byte":
            sig = bytes([sig[0] ^ 1]) + sig[1:13]
        if conflict == "partial-signature-with-archive":
            sig = sig[:13]
        _write_published_prefix(output, signature, sig)
    if conflict != "signature-byte":
        if conflict == "archive-byte":
            partial = bytes([partial[0] ^ 1]) + partial[1:]
        _write_published_prefix(output, source, partial)
    if conflict == "unrelated-name":
        (output / "unrelated.txt").write_text("held unrelated file", encoding="utf-8")
    if conflict == "wrong-pin":
        expected = "0" * 64
    if conflict == "missing-pin":
        expected = None
    before = {path.name: (path.stat().st_ino, path.read_bytes()) for path in output.iterdir()}
    with pytest.raises(stage.ordinary.CopyError, match=reason):
        stage.stage_published_sysupgrade(source, output, board_target="am3-s21", resume=True,
                                        expected_archive_sha256=expected)
    assert {path.name: (path.stat().st_ino, path.read_bytes()) for path in output.iterdir()} == before


def test_stage_published_resume_retries_after_partially_appending_valid_bytes(tmp_path, published_stage_pair, monkeypatch):
    source, signature = published_stage_pair
    output = tmp_path / "staged"
    output.mkdir(mode=0o700)
    original = source.read_bytes()
    _write_published_prefix(output, signature, signature.read_bytes())
    prefix = _write_published_prefix(output, source, original[:512])
    inode = prefix.stat().st_ino
    actual_append = stage._append_prefix

    def interrupted_append(directory, name, authenticated, before):
        actual_append(directory, name, authenticated[:1024], before)
        raise OSError("fixture archive append interrupted")

    def resume():
        return stage.stage_published_sysupgrade(source, output, board_target="am3-s21", resume=True,
                                               expected_archive_sha256=hashlib.sha256(original).hexdigest())

    with monkeypatch.context() as patch:
        patch.setattr(stage, "_append_prefix", interrupted_append)
        with pytest.raises(stage.ordinary.CopyError, match="append interrupted") as failure:
            resume()
    assert failure.value.outcome["partial_output_preserved"]
    assert prefix.stat().st_ino == inode and prefix.read_bytes() == original[:1024]
    assert resume()["full_output_readback"]
    assert prefix.stat().st_ino == inode and prefix.read_bytes() == original


@pytest.mark.parametrize("signature_bytes, archive_bytes", [(None, -1), (0, 512), (17, -1), (17, 512)])
def test_stage_published_repairs_exact_archive_first_transfer(
    tmp_path, published_stage_pair, signature_bytes, archive_bytes,
):
    source, signature = published_stage_pair
    output = tmp_path / "transfer"
    output.mkdir(mode=0o700)
    archive = source.read_bytes()
    detached = signature.read_bytes()
    copied = _write_published_prefix(output, source, archive if archive_bytes < 0 else archive[:archive_bytes])
    prefixes = {copied: copied.stat()}
    if signature_bytes is not None:
        companion = _write_published_prefix(output, signature, detached[:signature_bytes])
        prefixes[companion] = companion.stat()
    options = {"board_target": "am3-s21", "resume": True, "repair_transfer": True,
               "expected_archive_sha256": hashlib.sha256(archive).hexdigest()}

    checked = stage.stage_published_sysupgrade(source, output, **options)
    assert checked["detached_companion_repaired"]
    assert checked["full_output_readback"] and checked["output_synced"]
    assert checked["persistent_install_authorized"] is False
    assert copied.read_bytes() == archive and (output / signature.name).read_bytes() == detached
    assert all(os.path.samestat(path.stat(), before) for path, before in prefixes.items())
    if archive_bytes < 0:
        assert copied.stat().st_mtime_ns == prefixes[copied].st_mtime_ns

    checked = stage.stage_published_sysupgrade(source, output, **options)
    assert checked["full_output_readback"] and checked["detached_companion_repaired"] is False


@pytest.mark.parametrize("conflict, reason", [
    ("bad-archive", "differs from the authenticated prefix"),
    ("bad-companion", "differs from the authenticated prefix"),
    ("missing-pin", "archive SHA-256 is required"),
    ("wrong-pin", "differs from the supplied pin"),
    ("without-resume", "Use --repair-transfer with --resume"),
])
def test_stage_published_transfer_repair_rejects_unverified_inputs(tmp_path, published_stage_pair, conflict, reason):
    source, signature = published_stage_pair
    output = tmp_path / "transfer"
    output.mkdir(mode=0o700)
    archive = source.read_bytes()
    detached = signature.read_bytes()
    prefix = archive[:512]
    if conflict == "bad-archive":
        prefix = bytes([prefix[0] ^ 1]) + prefix[1:]
    if conflict == "bad-companion":
        _write_published_prefix(output, signature, bytes([detached[0] ^ 1]) + detached[1:17])
    _write_published_prefix(output, source, prefix)
    expected = hashlib.sha256(archive).hexdigest()
    if conflict == "missing-pin":
        expected = None
    if conflict == "wrong-pin":
        expected = "0" * 64
    before = {path.name: (path.stat().st_ino, path.read_bytes()) for path in output.iterdir()}

    with pytest.raises(stage.ordinary.CopyError, match=reason):
        stage.stage_published_sysupgrade(source, output, board_target="am3-s21", repair_transfer=True,
                                        resume=conflict != "without-resume", expected_archive_sha256=expected)
    assert {path.name: (path.stat().st_ino, path.read_bytes()) for path in output.iterdir()} == before


def test_stage_published_resume_refuses_a_concurrent_writer(tmp_path, published_stage_pair):
    import fcntl

    source, signature = published_stage_pair
    output = tmp_path / "staged"
    output.mkdir(mode=0o700)
    partial = signature.read_bytes()[:13]
    current = _write_published_prefix(output, signature, partial)
    directory = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(stage.ordinary.CopyError, match="already in use"):
            stage.stage_published_sysupgrade(source, output, board_target="am3-s21", resume=True,
                                             expected_archive_sha256=hashlib.sha256(source.read_bytes()).hexdigest())
        assert list(output.iterdir()) == [current] and current.read_bytes() == partial
    finally:
        os.close(directory)


def test_published_pair_checks_the_signed_board_and_package_only_authority(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(key).hex())
    archive = tmp_path / "DCENTOS_AML3_S21_beta20261002.tar"
    companion = archive.with_suffix(".tar.sig")
    _signed_sysupgrade_tar(archive, key, board_target="am3-s21pro")
    companion.write_bytes(key.sign(archive.read_bytes()))
    wrong = locate_signed_artifact_from_mapping({"board_target": "amlogic-s21"}, search_roots=[tmp_path])
    assert inspect_located_artifact(wrong).status == "board_mismatch"
    with pytest.raises(NonInstallableArtifactError, match="signed board_target"):
        InstallPackage.load(archive)

    _signed_sysupgrade_tar(archive, key, board_target="am3-s21", installable=False)
    companion.write_bytes(key.sign(archive.read_bytes()))
    located = locate_signed_artifact_from_mapping({"board_target": "amlogic-s21"}, search_roots=[tmp_path])
    inspected = inspect_located_artifact(located)
    assert not inspected.inspect_ok and inspected.archive_signature_status == "signed"
    assert "installable false" in inspected.reason
    with pytest.raises(NonInstallableArtifactError, match="installable false"):
        InstallPackage.load(archive)


def test_release_folder_uses_exact_archive_in_inspect_install_and_fleet_ota(tmp_path, monkeypatch, capsys):
    from dcent_toolbox.cli.commands import install, ota

    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(key).hex())
    parent = tmp_path / "published packages"
    parent.mkdir()
    archive = parent / "DCENTOS_AML3_S21_beta20261002.tar"
    sibling = parent / "DCENTOS_AML3_S21Pro_beta20261002.tar"
    for path, board in ((archive, "am3-s21"), (sibling, "am3-s21pro")):
        _signed_sysupgrade_tar(path, key, board_target=board)
        path.with_suffix(".tar.sig").write_bytes(key.sign(path.read_bytes()))
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(required=True)
    package_command.register(subparsers)
    install.register(subparsers)
    ota.register(subparsers)

    def run(*args):
        parsed = parser.parse_args([*args, "--release-board-target", "amlogic-s21"])
        parsed.output_format = "json"
        parsed.func(parsed)
        return json.loads(capsys.readouterr().out)

    result = run("package", "inspect", str(parent))
    assert result["valid"] and result["archive_signature_status"] == "signed"
    assert result["input_path"] == str(archive)

    def no_targets(args):
        assert args.firmware == str(archive)
        return []

    monkeypatch.setattr(install, "get_targets", no_targets)
    planned = run("install", "--firmware", str(parent), "--dry-run")
    assert planned["errors"][0]["code"] == "no_targets"

    planned = run("ota", "update-fleet", "192.0.2.10", "--package", str(parent), "--dry-run")
    row = planned["results"][0]
    assert row["ota_state"] == "dry_run_ready" and row["signature_status"] == "signed"
    assert archive.name in row["detail"] and sibling.name not in row["detail"]

    archive.with_suffix(".tar.sig").write_bytes(bytes(64))
    refused = run("install", "--firmware", str(parent), "--dry-run")
    assert refused["errors"][0]["code"] == "package_load_failed"
    assert "failed detached verification" in refused["errors"][0]["message"]


def test_release_folder_ambiguity_and_missing_signature_preserve_explicit_authority(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(key).hex())
    archive = tmp_path / "DCENTOS_XIL1_S9_beta20261002.tar"
    duplicate = tmp_path / "DCENTOS_XIL1_S9_stable20261119.tar"
    _signed_sysupgrade_tar(archive, key)
    signature = archive.with_suffix(".tar.sig")
    signature.write_bytes(key.sign(archive.read_bytes()))
    duplicate.touch()
    with pytest.raises(ValueError, match="Supply the exact .tar path"):
        InstallPackage.load(tmp_path, release_board_target="am1-s9")
    assert InstallPackage.load(archive, release_board_target="am1-s9").signature_status == "signed"
    with pytest.raises(ValueError, match="does not match the requested board"):
        InstallPackage.load(archive, release_board_target="am3-s21")
    duplicate.unlink()
    signature.unlink()
    with pytest.raises(ValueError, match=r"Keep the published \.tar\.sig"):
        InstallPackage.load(tmp_path, release_board_target="am1-s9")
    with pytest.raises(ValueError, match="signature is missing"):
        InstallPackage.load(archive)


def test_install_wizard_accepts_verified_published_files_and_requires_duplicate_selection(tmp_path, monkeypatch):
    pytest.importorskip("textual")
    from dcent_toolbox.tui.catalog import scan_catalog
    from dcent_toolbox.tui.install.wizard_steps.artifact import ArtifactStep
    from dcent_toolbox.tui.widgets.install_wizard import InstallWizard

    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(key).hex())
    monkeypatch.setenv("DCENT_ARTIFACT_DIR", str(tmp_path))
    monkeypatch.delenv("DCENT_FIRMWARE_DIR", raising=False)
    base = tmp_path / "DCENTOS_AML3_S21_beta20261002.tar"
    sibling = tmp_path / "DCENTOS_AML3_S21Pro_beta20261002.tar"
    denied = tmp_path / "DCENTOS_AML3_S21XP_beta20261002.tar"
    altered = tmp_path / "DCENTOS_AML3_S21_beta20261119.tar"
    for path, board in ((base, "am3-s21"), (sibling, "am3-s21pro"), (denied, "am3-s21xp")):
        _signed_sysupgrade_tar(path, key, board_target=board, installable=path != denied)
        path.with_suffix(".tar.sig").write_bytes(key.sign(path.read_bytes()))
    listed = scan_catalog([tmp_path])
    assert {item.path for item in listed} == {base, sibling}

    target = "192.0.2.10"
    contexts = {target: {"board_target": "amlogic-s21", "model": "Antminer S21", "firmware_type": "stock"}}
    wizard = InstallWizard(targets=[target], contexts=contexts, artifacts=listed)
    wizard._refresh_filtered_artifacts()
    assert [item.path for item in wizard.state["filtered_artifacts"]] == [base]
    assert ArtifactStep.can_advance(wizard.state)
    assert wizard._install_args() == {"firmware": str(base), "release_board_target": "am3-s21"}

    altered.write_bytes(base.read_bytes())
    altered.with_suffix(".tar.sig").write_bytes(bytes(64))
    assert {item.path for item in scan_catalog([tmp_path])} == {base, sibling}
    altered.with_suffix(".tar.sig").write_bytes(key.sign(altered.read_bytes()))
    wizard = InstallWizard(targets=[target], contexts=contexts, artifacts=scan_catalog([tmp_path]))
    wizard._refresh_filtered_artifacts()
    assert {item.path for item in wizard.state["filtered_artifacts"]} == {base, altered}
    assert wizard.state["chosen_artifact_path"] is None
    assert "Select the archive" in ArtifactStep.render(wizard.state)
    assert not ArtifactStep.can_advance(wizard.state)
    ArtifactStep.select_next(wizard.state, 1)
    assert ArtifactStep.can_advance(wizard.state)
    assert wizard._install_args()["release_board_target"] == "am3-s21"

    Path(wizard.state["chosen_artifact_path"]).with_suffix(".tar.sig").unlink()
    with pytest.raises(ValueError, match=r"Keep the published \.tar\.sig"):
        InstallPackage.load(wizard._install_args()["firmware"], release_board_target="am3-s21")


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


@pytest.mark.parametrize("case", ("verified", "wrong-key", "bad-payload", "bad-maturity", "bad-version"))
def test_package_inspect_distinguishes_signed_runtime_only_artifacts(tmp_path, monkeypatch, case):
    key = Ed25519PrivateKey.generate()
    trusted_key = Ed25519PrivateKey.generate() if case == "wrong-key" else key
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", _raw_public_key(trusted_key).hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    package_path = tmp_path / "runtime-only.tar"
    _signed_sysupgrade_tar(
        package_path, key, board_target="am3-s19jproa", installable=False,
        tamper_metadata=case == "bad-payload",
        artifact_maturity="unsupported" if case == "bad-maturity" else "experimental",
        version="" if case == "bad-version" else "0.20.1",
    )

    result = package_command.inspect_package(package_path)

    assert result["valid"] is False
    assert result["installable"] is False
    assert result["device_contact"] == "none"
    assert result["signature_status"] == ("invalid" if case == "wrong-key" else "signed")
    if case == "verified":
        assert result["validity"] == "valid_noninstallable"
        assert result["next_step_state"] == "verified_runtime_only"
        assert result["recommended_command"] == "Review the verified runtime package locally"
        assert "Installation and update are unavailable" in result["detail"]
    else:
        assert result["validity"] == "invalid"
        assert result["next_step_state"] == "blocked_local_invalid"
    with pytest.raises(NonInstallableArtifactError, match="installable false"):
        InstallPackage.load(package_path)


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
