# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from dcent_toolbox.core.am1_sibling_external_media import (
    Am1SiblingExternalMediaError,
    build_am1_sibling_external_media,
)


def _write_candidate(root: Path) -> None:
    boot = bytearray(b"\xfe\xff\xff\xea" * 16)
    boot[0x20:0x24] = b"\x66\x55\x99\xaa"
    boot[0x24:0x28] = b"XNLX"
    files = {
        "BOOT.BIN": bytes(boot),
        "uEnv.txt": b"bootargs=console=ttyPS0\nbootcmd=run sdboot\n",
        "system.bit": b"\x00\x09\x0f\xf0" + b"bitstream" * 10,
        "uImage": b"\x27\x05\x19\x56" + b"kernel" * 12,
        "devicetree.dtb": b"\xd0\x0d\xfe\xed" + b"dtb" * 24,
        "uramdisk.image.gz": b"\x27\x05\x19\x56" + b"rootfs" * 12,
    }
    for name, payload in files.items():
        (root / name).write_bytes(payload)
    roles = {
        "boot_container": "BOOT.BIN",
        "boot_environment": "uEnv.txt",
        "fpga_bitstream": "system.bit",
        "kernel": "uImage",
        "device_tree": "devicetree.dtb",
        "rootfs": "uramdisk.image.gz",
    }
    manifest = {
        "schema_version": 1,
        "board_target": "am1-s11",
        "control_board_id": "xilinx-7010",
        "soc_model": "xc7z010",
        "layout": "am1-split-fat-v1",
        "boot_container_components": ["fsbl", "fpga_bitstream", "u-boot"],
        "boot_source": {
            "kind": "model_specific_forensic_capture",
            "reference": "synthetic test fixture; not a trust anchor",
            "sha256": "ab" * 32,
        },
        "sd_boot_selector": {
            "mechanism": "fixture boot-mode strap",
            "reference": "synthetic test fixture",
        },
        "artifacts": {
            role: {
                "path": name,
                "sha256": hashlib.sha256(files[name]).hexdigest(),
                "size": len(files[name]),
            }
            for role, name in roles.items()
        },
    }
    (root / "am1-sd-evidence.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )


def test_builds_verified_experimental_host_image_without_install_authority(
    tmp_path: Path,
) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    _write_candidate(bundle)
    output = tmp_path / "out" / "s11.img"

    result = build_am1_sibling_external_media(
        "am1-s11",
        bundle,
        output,
        control_board_id="xilinx-7010",
        image_size_mb=32,
    )

    assert result["state"] == "experimental-host-artifact-built-untrusted-source"
    assert result["artifact_build_authorized"] is True
    assert result["fat_readback_verified"] is True
    assert result["builder_backend"] == "handrolled"
    assert result["external_media_write_authorized"] is False
    assert result["operator_boot_authorized"] is False
    assert result["persistent_install_authorized"] is False
    assert result["cold_boot_witnessed"] is False
    assert result["device_contact"] == "none"
    assert result["network_contact"] == "none"
    assert output.stat().st_size == 32 * 1024 * 1024
    assert hashlib.sha256(output.read_bytes()).hexdigest() == result["image_sha256"]

    sidecar = Path(result["manifest_path"])
    document = json.loads(sidecar.read_text(encoding="utf-8"))
    assert document["source_manifest_sha256"] == hashlib.sha256(
        (bundle / "am1-sd-evidence.json").read_bytes()
    ).hexdigest()
    assert document["source_analysis"]["builder_authorized"] is True
    assert document["source_analysis"]["block_device_write_authorized"] is False
    assert document["proof_scope"] == (
        "self-declared-hash-bound-experimental-host-artifact-only"
    )


def test_refuses_source_changed_after_manifest_hash(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    _write_candidate(bundle)
    (bundle / "uImage").write_bytes(b"\x27\x05\x19\x56changed")

    with pytest.raises(Am1SiblingExternalMediaError, match="bundle refused"):
        build_am1_sibling_external_media(
            "am1-s11", bundle, tmp_path / "s11.img", image_size_mb=32
        )


def test_refuses_hardlinked_source(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    _write_candidate(bundle)
    alias = tmp_path / "kernel-alias"
    try:
        os.link(bundle / "uImage", alias)
    except OSError:
        pytest.skip("hard links are not available on this host")

    with pytest.raises(Am1SiblingExternalMediaError, match="hard-link aliases"):
        build_am1_sibling_external_media(
            "am1-s11", bundle, tmp_path / "s11.img", image_size_mb=32
        )


def test_refuses_existing_output_without_replacement(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    _write_candidate(bundle)
    output = tmp_path / "s11.img"
    output.write_bytes(b"operator-data")

    with pytest.raises(Am1SiblingExternalMediaError, match="refusing to overwrite"):
        build_am1_sibling_external_media(
            "am1-s11", bundle, output, image_size_mb=32
        )
    assert output.read_bytes() == b"operator-data"


def test_refuses_symlink_bundle(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    _write_candidate(bundle)
    linked = tmp_path / "linked"
    try:
        linked.symlink_to(bundle, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not permitted on this host")

    with pytest.raises(Am1SiblingExternalMediaError, match="real directory"):
        build_am1_sibling_external_media(
            "am1-s11", linked, tmp_path / "s11.img", image_size_mb=32
        )
