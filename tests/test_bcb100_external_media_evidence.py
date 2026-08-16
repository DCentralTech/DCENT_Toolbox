# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
from pathlib import Path
import socket
import subprocess

import pytest

from dcent_toolbox.core.bcb100_external_media_evidence import (
    Bcb100EvidenceError,
    analyze_bcb100_held_corpus,
    write_bcb100_evidence_report,
)


def _held_fixture(root: Path) -> None:
    bcb = root / "research/repos/BCB100"
    ipc = bcb / (
        "FAB-BRR_CB_P03_REV_A1_1-STM32MP157-A.3/IPC-2581 Files/"
        "BRR_CB_P03_REV_A1_1-STM32MP157.cvg"
    )
    config = root / "research/repos/bos-build/defaults/stm32mp15_ii1.conf"
    bootstrap = root / "research/repos/bos-build/scripts/00_bootstrap.sh"
    bos_readme = root / "research/repos/bos-build/README.md"
    ipc.parent.mkdir(parents=True)
    config.parent.mkdir(parents=True)
    bootstrap.parent.mkdir(parents=True, exist_ok=True)
    (bcb / "README.md").write_text(
        "STM32MP157CAB3\n128 MB RAM and 4GB of eMMC memory\n"
        "By default eMMC is chosen as the default boot option\n"
        "the MPU will boot OS from the SD card\n",
        encoding="utf-8",
    )
    ipc.write_text(
        '<IPC-2581 board="BRR_CB_P03_REV_A1_1">'
        '<PadStack net="UART4_RX"/><PadStack net="UART4_TX"/>'
        '<PadStack net="BOOT0"/><PadStack net="BOOT1"/><PadStack net="BOOT2"/>'
        '<PadStack net="CARD_DETECT"/><PadStack net="SDMMC1_CK"/>'
        '<PadStack net="SDMMC2_CK"/></IPC-2581>',
        encoding="utf-8",
    )
    config.write_text(
        "CONFIG_TARGET_stm32mp15_ii1=y\n"
        "CONFIG_TARGET_DEVICE_stm32mp15_ii1_DEVICE_emmc=y\n"
        "CONFIG_TARGET_DEVICE_stm32mp15_ii1_DEVICE_sd=y\n"
        "CONFIG_PACKAGE_boot-stm32mp15_ii1=y\n"
        "CONFIG_EXTERNAL_ARM_TRUSTED_FIRMWARE_STM32MP15_TREE=\"../arm-trusted-firmware-stm\"\n"
        "CONFIG_EXTERNAL_KERNEL_TREE=\"../linux-stm\"\n"
        "CONFIG_EXTERNAL_UBOOT_STM32MP15_TREE=\"../u-boot-stm\"\n",
        encoding="utf-8",
    )
    bootstrap.write_text(
        "repos=(openwrt bos-assets bos-packages linux-stm u-boot-stm arm-trusted-firmware-stm)\n",
        encoding="utf-8",
    )
    bos_readme.write_text(
        "\n".join(
            (
                "openwrt-stm32mp15-ii1-emmc-mmcblk0bootx.img.gz",
                "openwrt-stm32mp15-ii1-emmc-mmcblk0.img.gz",
                "openwrt-stm32mp15-ii1-emmc-squashfs-mmcblk0gp0.img",
                "openwrt-stm32mp15-ii1-emmc-squashfs-sysupgrade.tar",
                "openwrt-stm32mp15-ii1-sd-squashfs-user.img.gz",
                "openwrt-stm32mp15-ii1-sd-squashfs-sysupgrade.tar",
                "echo 0 > /sys/class/block/mmcblk0boot0/force_ro",
                "echo 0 > /sys/class/block/mmcblk0boot1/force_ro",
                "mmc bootbus set single_backward x1 x1 /dev/mmcblk0",
                "dd if=/dev/zero of=/dev/mmcblk0 bs=4M count=4",
                "dd if=$FSBL of=/dev/mmcblk0boot0 bs=4096 conv=fsync",
                "dd if=$FSBL of=/dev/mmcblk0boot1 bs=4096 conv=fsync",
                "mmc bootpart enable 1 1 /dev/mmcblk0",
                "dd if=$FIP of=/dev/mmcblk0 bs=4096 conv=fsync",
                "dd if=rootfs.img of=/dev/mmcblk0gp0 bs=4M conv=fsync",
                "mmc write_reliability set -y 0 /dev/mmcblk0",
            )
        ),
        encoding="utf-8",
    )


def test_held_sources_prove_selection_not_a_bootable_artifact(tmp_path: Path) -> None:
    _held_fixture(tmp_path)

    result = analyze_bcb100_held_corpus(tmp_path)

    assert result.board_target == "bcb100-s19jpro"
    assert result.state == "held-corpus-boot-contract-incomplete"
    assert result.proof_facets["sd_boot_selection"] == "held-open-hardware-source"
    assert result.proof_facets["boot_chain_bytes"] == "missing"
    assert result.proof_facets["media_partition_layout"] == (
        "write-topology-documented-generated-layout-source-missing"
    )
    assert result.proof_facets["emmc_manual_write_topology"] == (
        "held-build-documentation"
    )
    assert result.expected_bos_artifacts == (
        "openwrt-stm32mp15-ii1-emmc-mmcblk0bootx.img.gz",
        "openwrt-stm32mp15-ii1-emmc-mmcblk0.img.gz",
        "openwrt-stm32mp15-ii1-emmc-squashfs-mmcblk0gp0.img",
        "openwrt-stm32mp15-ii1-emmc-squashfs-sysupgrade.tar",
        "openwrt-stm32mp15-ii1-sd-squashfs-user.img.gz",
        "openwrt-stm32mp15-ii1-sd-squashfs-sysupgrade.tar",
    )
    assert any("/dev/mmcblk0boot0" in item for item in result.emmc_write_topology)
    assert any("one-time" in item.lower() for item in result.blockers)
    assert len(result.source_evidence) == 5
    assert result.proof_facets["debug_uart_nets"] == "held-ipc2581-source"
    assert result.proof_facets["recovery_operational_contract"] == "missing"
    assert result.artifact_generation_authorized is False
    assert result.external_media_write_authorized is False
    assert result.matrix_external_media_write_allowed is False
    assert result.raw_device_reachable is False
    assert any("u-boot-stm" in item for item in result.missing_evidence)
    rendered = json.dumps(result.to_dict()).lower()
    assert (
        '"proof_ceiling": "hardware-build-and-manual-write-topology-evidence"'
        in rendered
    )
    assert '"boot_witness": "not_observed"' in rendered
    assert '"state": "bootable"' not in rendered
    assert '"state": "installed"' not in rendered


def test_exact_board_identity_fails_closed(tmp_path: Path) -> None:
    _held_fixture(tmp_path)
    with pytest.raises(Bcb100EvidenceError, match="must be exact"):
        analyze_bcb100_held_corpus(tmp_path, board_target="bcb100")


def test_no_contact_or_helper_execution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _held_fixture(tmp_path)

    def _forbidden(*args, **kwargs):
        raise AssertionError("BCB100 evidence preflight attempted external contact")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(subprocess, "run", _forbidden)
    monkeypatch.setattr(subprocess, "Popen", _forbidden)

    result = analyze_bcb100_held_corpus(tmp_path)
    assert result.device_contact == "none"
    assert result.network_contact == "none"
    assert result.execution_state == "not_started"


def test_source_symlink_is_refused(tmp_path: Path) -> None:
    _held_fixture(tmp_path)
    readme = tmp_path / "research/repos/BCB100/README.md"
    real = tmp_path / "real-readme"
    readme.replace(real)
    try:
        readme.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not permitted on this host")
    with pytest.raises(Bcb100EvidenceError, match="must not be a symlink"):
        analyze_bcb100_held_corpus(tmp_path)


def test_source_multilink_is_refused(tmp_path: Path) -> None:
    _held_fixture(tmp_path)
    readme = tmp_path / "research/repos/BCB100/README.md"
    real = tmp_path / "real-readme"
    readme.replace(real)
    try:
        readme.hardlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("hardlink creation is not permitted on this host")
    with pytest.raises(Bcb100EvidenceError, match="multiply linked"):
        analyze_bcb100_held_corpus(tmp_path)


def test_report_output_cannot_alias_or_replace_a_source(tmp_path: Path) -> None:
    _held_fixture(tmp_path)
    result = analyze_bcb100_held_corpus(tmp_path)
    source = tmp_path / "research/repos/BCB100/README.md"

    with pytest.raises(Bcb100EvidenceError, match="must not already exist"):
        write_bcb100_evidence_report(result, source)

    report = tmp_path / "report.json"
    created = write_bcb100_evidence_report(result, report)
    saved = json.loads(created.read_text(encoding="utf-8"))
    assert saved["artifact_generation_authorized"] is False
    assert saved["external_media_write_authorized"] is False
    with pytest.raises(Bcb100EvidenceError, match="must not already exist"):
        write_bcb100_evidence_report(result, report)


def test_report_symlink_output_is_refused(tmp_path: Path) -> None:
    _held_fixture(tmp_path)
    result = analyze_bcb100_held_corpus(tmp_path)
    backing = tmp_path / "backing.json"
    backing.write_text("do not replace", encoding="utf-8")

    symlink = tmp_path / "report-symlink.json"
    try:
        symlink.symlink_to(backing)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not permitted on this host")
    with pytest.raises(Bcb100EvidenceError, match="must not already exist"):
        write_bcb100_evidence_report(result, symlink)


def test_report_hardlink_output_is_refused(tmp_path: Path) -> None:
    _held_fixture(tmp_path)
    result = analyze_bcb100_held_corpus(tmp_path)
    backing = tmp_path / "backing.json"
    backing.write_text("do not replace", encoding="utf-8")
    hardlink = tmp_path / "report-hardlink.json"
    try:
        hardlink.hardlink_to(backing)
    except (OSError, NotImplementedError):
        pytest.skip("hardlink creation is not permitted on this host")
    with pytest.raises(Bcb100EvidenceError, match="must not already exist"):
        write_bcb100_evidence_report(result, hardlink)
