# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""TD-003 planner guards for stock Amlogic S19 XP / S19j XP.

These platforms are Experimental feature / In development carriers. A stock
Bitmain Amlogic unit can present the same seven-partition layout as the older
rootfs-window lab path, so S19 XP must be classified before the generic
``amlogic-stock`` fallback and must never arm ``AMLOGIC_ROOTFS_WINDOW``.
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.installer import _amlogic_product_family_hint
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import MinerState, detect_board_target


def _stock_s19xp_gather_output() -> str:
    return """
KERNEL_VER=4.9.113
HOSTNAME=Antminer
ARCH=aarch64
FW_TYPE=stock
FW_VER=Tue Jan 15 12:00:00 CST 2023
SOC=amlogic
MODEL=Antminer S19 XP
MAC=aa:bb:cc:dd:ee:ff
MTD_COUNT=7
MTD_LINE=mtd0: 00200000 00020000 "bootloader"
MTD_LINE=mtd1: 00800000 00020000 "tpl"
MTD_LINE=mtd2: 00200000 00020000 "misc"
MTD_LINE=mtd3: 01000000 00020000 "recovery"
MTD_LINE=mtd4: 02000000 00020000 "boot"
MTD_LINE=mtd5: 00500000 00020000 "config"
MTD_LINE=mtd6: 0b900000 00020000 "nvdata"
HAS_FLASH_ERASE=yes
HAS_NANDWRITE=yes
HAS_NANDDUMP=yes
HAS_SHA256SUM=yes
HAS_UBIFORMAT=yes
STOCK_DAEMONC_LINK=/usr/sbin/update-daemon
STOCK_UPDATE_DAEMON_PRESENT=yes
STOCK_UPDATE_DAEMON_RUNNING=no
STOCK_UPDATE_DAEMON_PORT_22322=no
STOCK_UPDATEPORC_MODE=-rwx------:root:root
STOCK_UPDATEPORC_EXEC_BY_USER=no
TMP_FREE_KB=180000
RAM_MB=1024
NAND_BLOCK0=ok
GATHER_DONE
"""


class _FakeRootStockAmlogicSession:
    user = "root"
    password = "root"

    def __init__(self, output: str):
        self.output = output
        self.closed = False

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644):
        assert remote_path == "/tmp/dcent_gather.sh"
        assert data
        assert mode == 0o755

    async def exec_command(self, command: str, timeout: float = 30.0):
        assert command == "sh /tmp/dcent_gather.sh; rm -f /tmp/dcent_gather.sh"
        return 0, self.output

    def close(self):
        self.closed = True


def _am3_s19xp_package() -> InstallPackage:
    return InstallPackage(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        manifest=PackageManifest(
            package_type="sysupgrade",
            board_family="am3",
            board_target="am3-s19xp",
            target_side_sysupgrade=False,
            toolbox_install_mode="host_driven_rootfs_window_lab",
            toolbox_target_side_sysupgrade=False,
        ),
        manifest_bytes=b"{}",
    )


def _restore_verified_amlogic_artifacts(tmp_path):
    artifact_dir = tmp_path / "amlogic-s19xp-artifacts"
    artifact_dir.mkdir()
    (artifact_dir / "backup.uimage").write_bytes(b"\x27\x05\x19\x56backup")
    (artifact_dir / "manifest.json").write_text(
        """{
  "miner_ip": "192.168.1.150",
  "model": "Antminer S19 XP",
  "mac": "aa:bb:cc:dd:ee:ff",
  "firmware": "stock",
  "firmware_version": "Tue Jan 15 12:00:00 CST 2023",
  "board_target": "amlogic-s19xp",
  "backup_sha256": "backup"
}""",
        encoding="utf-8",
    )
    (artifact_dir / "restore_manifest.json").write_text(
        """{
  "match": true,
  "actual_sha256": "backup"
}""",
        encoding="utf-8",
    )
    return artifact_dir


@pytest.mark.parametrize(
    "value",
    [
        "Antminer S19 XP",
        "Antminer S19J XP",
        "amlogic-s19xp",
        "s19j-xp",
    ],
)
def test_amlogic_product_family_hint_separates_s19xp(value):
    assert _amlogic_product_family_hint(value) == "s19xp"


def test_detect_board_target_names_s19xp_before_amlogic_stock_layout():
    state = MinerState(
        arch="aarch64",
        soc="amlogic",
        model="Antminer S19 XP",
        ram_mb=1024,
        tmp_free_kb=180_000,
        kernel_version="4.9.113",
        hostname="Antminer",
        mtd_count=7,
        mtd_lines=[
            'mtd0: 00200000 00020000 "bootloader"',
            'mtd1: 00800000 00020000 "tpl"',
            'mtd2: 00200000 00020000 "misc"',
            'mtd3: 01000000 00020000 "recovery"',
            'mtd4: 02000000 00020000 "boot"',
            'mtd5: 00500000 00020000 "config"',
            'mtd6: 0b900000 00020000 "nvdata"',
        ],
    )

    assert detect_board_target(state) == "amlogic-s19xp"


def test_install_support_fact_stock_amlogic_s19xp_evidence_gap():
    facts = {fact.route_id: fact for fact in installer.iter_install_support_facts()}
    fact = facts["stock-amlogic-s19xp-evidence-gap"]

    assert fact.source_firmware == "stock"
    assert fact.board_family == "amlogic"
    assert fact.board_target == "amlogic-s19xp"
    assert fact.product_family == "s19xp"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert "rootfs-window writer is not used" in fact.notes


def test_create_install_plan_stock_s19xp_stays_evidence_gap(monkeypatch, tmp_path):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(_stock_s19xp_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="192.168.1.150"),
            _am3_s19xp_package(),
            artifact_dir=str(_restore_verified_amlogic_artifacts(tmp_path)),
            accept_unsigned_package_lab_only=True,
        )
    )

    assert plan.source_firmware == "stock"
    assert plan.board_family == "amlogic"
    assert plan.board_target == "amlogic-s19xp"
    assert plan.route_id == "stock-amlogic-s19xp-evidence-gap"
    assert plan.planner_outcome == "evidence-gap"
    assert plan.method is None
    assert "persistent-install" not in plan.available_capabilities


def test_create_install_plan_stale_stock_s19xp_hint_refuses_rootfs_window(
    monkeypatch,
    tmp_path,
):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(_stock_s19xp_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    monkeypatch.setattr(installer, "detect_board_target", lambda state: "amlogic-stock")

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="192.168.1.150"),
            _am3_s19xp_package(),
            artifact_dir=str(_restore_verified_amlogic_artifacts(tmp_path)),
            accept_unsigned_package_lab_only=True,
        )
    )

    assert plan.board_target == "amlogic-stock"
    assert plan.method is None
    assert plan.route_id == "stock-amlogic-stock-evidence-gap"
    assert any("S19 XP product hint detected" in blocker for blocker in plan.blockers)
    assert "persistent-install" not in plan.available_capabilities
