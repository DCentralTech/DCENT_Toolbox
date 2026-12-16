# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import socket
import struct
import subprocess
import tarfile

import pytest

from dcent_toolbox.core import bcb100_braiins_package as braiins
from dcent_toolbox.core.bcb100_external_media_evidence import (
    Bcb100EvidenceError,
    analyze_bcb100_held_corpus,
    write_bcb100_evidence_report,
)
from tests.test_flattened_device_tree import _begin, _build_fdt, _property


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


def _fip_fixture(compatible: str) -> bytes:
    strings = b"compatible\0model\0reg\0mmc0\0mmc1\0bus-width\0non-removable\0"
    structure = b"".join((
        _begin(b""),
        _property(0, f"{compatible}\0st,stm32mp157\0".encode("ascii")),
        _property(11, b"BCB100 fixture\0"),
        _begin(b"memory@c0000000"),
        _property(17, struct.pack(">II", 0xC0000000, 0x08000000)),
        struct.pack(">I", 2),
        _begin(b"aliases"),
        _property(21, b"/emmc\0"),
        _property(26, b"/sd\0"),
        struct.pack(">I", 2),
        _begin(b"emmc"),
        _property(31, struct.pack(">I", 8)),
        _property(41, b""),
        struct.pack(">I", 2),
        _begin(b"sd"),
        _property(31, struct.pack(">I", 4)),
        struct.pack(">III", 2, 2, 9),
    ))
    dtb = _build_fdt(structure, strings)
    table = bytearray(struct.pack("<IIQ", 0xAA640001, 1, 0))
    payloads = bytearray()
    for identifier, role in braiins._ROLE_UUIDS.items():
        payload = dtb if role.endswith("-config") else b"fixture"
        table += struct.pack("<16sQQQ", identifier, 256 + len(payloads), len(payload), 0)
        payloads += payload
    table += struct.pack("<16sQQQ", bytes(16), 256 + len(payloads), 0, 0)
    return bytes(table + payloads)


def _emmc_fixture(*, wrong_revision: bool = False) -> bytes:
    header = bytearray(256)
    header[:4] = b"STM2"
    payload = b"test first stage"
    struct.pack_into("<6I", header, 68, sum(payload), 0x10000, len(payload), 2, 0, 1)
    rootfs = bytearray(96)
    rootfs[:4] = b"hsqs"
    struct.pack_into("<HH", rootfs, 28, 4, 0)
    struct.pack_into("<Q", rootfs, 40, len(rootfs))
    files = {
        "COMMAND": b"must never execute",
        "CONTROL": b"BOARD=stm32mp15_ii1-emmc\n",
        "rootfs.img": rootfs,
        "version.json": b"{}",
    }
    for variant, compatible in braiins._VARIANTS.items():
        files[f"tf-a_am2_{variant}.stm32"] = header + payload
        if wrong_revision and variant == "p03_a12":
            compatible = braiins._VARIANTS["default"]
        files[f"fip_am2_{variant}.bin"] = _fip_fixture(compatible)
    fixture = io.BytesIO()
    with tarfile.open(fileobj=fixture, mode="w") as archive:
        for name, data in files.items():
            item = tarfile.TarInfo(f"sysupgrade-stm32mp15_ii1-emmc/{name}")
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    return fixture.getvalue()


def test_published_emmc_evidence_identifies_both_revisions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _held_fixture(tmp_path)
    candidate = tmp_path / "braiins-bcb100.tar"
    raw = _emmc_fixture()
    candidate.write_bytes(raw)
    with pytest.raises(Bcb100EvidenceError, match="published Braiins 26.04"):
        analyze_bcb100_held_corpus(tmp_path, braiins_emmc=candidate)
    monkeypatch.setattr(braiins, "BRAIINS_BCB100_EMMC_SHA256", hashlib.sha256(raw).hexdigest())

    result = analyze_bcb100_held_corpus(tmp_path, braiins_emmc=candidate).to_dict()
    package = result["braiins_emmc_package"]
    assert package["boot_medium"] == "emmc"
    assert package["archive_identity"] == "matched-published-sha256"
    assert package["device_admission"] == "unverified"
    assert package["rootfs"]["bytes_used"] == 96
    assert package["members"]["COMMAND"]["sha256"] == hashlib.sha256(b"must never execute").hexdigest()
    for variant, compatible in braiins._VARIANTS.items():
        hw_config = package["revisions"][variant]["fip_entries"]["hw-config"]
        assert hw_config["compatible"] == (compatible, "st,stm32mp157")
        assert hw_config["declared_ddr_reg"] == (0xC0000000, 0x08000000)
        assert hw_config["declared_mmc_aliases"]["mmc0"] == {
            "node": "/emmc", "bus_width": 8, "non_removable": True,
        }
        assert hw_config["declared_mmc_aliases"]["mmc1"] == {
            "node": "/sd", "bus_width": 4, "non_removable": False,
        }
    assert result["artifact_generation_authorized"] is False
    assert result["matrix_external_media_write_allowed"] is False
    assert result["proof_facets"]["boot_witness"] == "not_observed"
    assert any("exact ii1 SD disk" in gap for gap in result["missing_evidence"])


def test_emmc_pin_does_not_hide_a_revision_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _held_fixture(tmp_path)
    candidate = tmp_path / "braiins-bcb100.tar"
    raw = _emmc_fixture(wrong_revision=True)
    candidate.write_bytes(raw)
    monkeypatch.setattr(braiins, "BRAIINS_BCB100_EMMC_SHA256", hashlib.sha256(raw).hexdigest())
    with pytest.raises(Bcb100EvidenceError, match="hw-config device tree disagrees"):
        analyze_bcb100_held_corpus(tmp_path, braiins_emmc=candidate)


def test_emmc_structure_checks_extent_overlap_and_first_stage_checksum() -> None:
    raw_fip = bytearray(_fip_fixture(braiins._VARIANTS["default"]))
    struct.pack_into("<Q", raw_fip, 16 + 40 + 16, 256)
    with pytest.raises(ValueError, match="payloads overlap"):
        braiins._fip(bytes(raw_fip), braiins._VARIANTS["default"])
    first_stage = bytearray(257)
    first_stage[:4] = b"STM2"
    struct.pack_into("<III", first_stage, 68, 2, 0x10000, 1)
    with pytest.raises(ValueError, match="payload checksum mismatch"):
        braiins._stm32_stage(bytes(first_stage))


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
