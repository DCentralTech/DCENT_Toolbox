from __future__ import annotations

import hashlib
import io
import json
import tarfile

from dcent_toolbox.cli.commands import package as package_command
from dcent_toolbox.core.install_package import InstallPackage, MAX_ROOTFS_SIZE, UIMAGE_MAGIC


def _add_tar_bytes(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def _am3_sysupgrade_tar(path) -> None:
    kernel = b"\x27\x05\x19\x56kernel"
    root = b"\x27\x05\x19\x56root"
    manifest = {
        "schema": 1,
        "product": "DCENT_OS",
        "family": "antminer",
        "package_type": "sysupgrade",
        "board_family": "am3",
        "board": "am3-s21",
        "board_target": "am3-s21",
        "version": "test",
        "status": "host_driven_only",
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
        },
        "toolbox": {
            "install_mode": "host_driven_rootfs_window_lab",
            "target_side_sysupgrade": False,
        },
    }

    with tarfile.open(path, "w") as tar:
        _add_tar_bytes(tar, "sysupgrade-am3-s21/MANIFEST.json", json.dumps(manifest).encode("utf-8"))
        _add_tar_bytes(tar, "sysupgrade-am3-s21/kernel", kernel)
        _add_tar_bytes(tar, "sysupgrade-am3-s21/root", root)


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

    assert result["valid"] is True
    assert result["target_side_sysupgrade"] is False
    assert result["toolbox_install_mode"] == "host_driven_rootfs_window_lab"
    assert result["toolbox_target_side_sysupgrade"] is False

    csv_text = package_command._format_csv(result)
    assert "target_side_sysupgrade" in csv_text
    assert "host_driven_rootfs_window_lab" in csv_text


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
