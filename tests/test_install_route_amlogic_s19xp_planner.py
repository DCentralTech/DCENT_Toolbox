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
from dcent_toolbox.core.installer import _amlogic_product_family_hint
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import MinerState, detect_board_target
from tests.authority_package_fixtures import make_unsigned_lab_package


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


def _am3_s19xp_package():
    return make_unsigned_lab_package(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        board_family="am3",
        board_target="am3-s19xp",
        target_side_sysupgrade=False,
        installable=False,
        toolbox_install_mode="package_only_denied",
        toolbox_target_side_sysupgrade=False,
    )


def _restore_verified_amlogic_artifacts(tmp_path):
    artifact_dir = tmp_path / "amlogic-s19xp-artifacts"
    artifact_dir.mkdir()
    (artifact_dir / "backup.uimage").write_bytes(b"\x27\x05\x19\x56backup")
    (artifact_dir / "manifest.json").write_text(
        """{
  "miner_ip": "203.0.113.150",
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


@pytest.mark.parametrize("value", ["Antminer S19 XP", "amlogic-s19xp"])
def test_amlogic_product_family_hint_separates_s19xp(value):
    assert _amlogic_product_family_hint(value) == "s19xp"


@pytest.mark.parametrize("value", ["Antminer S19J XP", "s19j-xp", "amlogic-s19jxp"])
def test_amlogic_product_family_hint_separates_s19jxp(value):
    assert _amlogic_product_family_hint(value) == "s19jxp"


@pytest.mark.parametrize(
    "value",
    ["Antminer S19j Pro+", "s19j-pro-plus", "amlogic-s19jproplus", "BHB42612"],
)
def test_amlogic_product_family_hint_separates_s19jproplus(value):
    assert _amlogic_product_family_hint(value) == "s19jproplus"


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


def test_detect_board_target_names_s19jxp_before_s19xp_and_stock_layout():
    state = MinerState(
        arch="aarch64",
        soc="amlogic",
        model="Antminer S19j XP",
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

    assert detect_board_target(state) == "amlogic-s19jxp"


def test_detect_board_target_names_s19jproplus_before_s19j_and_stock_layout():
    state = MinerState(
        arch="aarch64",
        soc="amlogic",
        model="Antminer S19j Pro+",
        hwid="BHB42612",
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

    assert detect_board_target(state) == "amlogic-s19jproplus"


def test_install_support_fact_stock_amlogic_s19xp_evidence_gap():
    facts = {fact.route_id: fact for fact in installer.iter_install_support_facts()}
    fact = facts["stock-amlogic-s19xp-evidence-gap"]

    assert fact.source_firmware == "stock"
    assert fact.board_family == "amlogic"
    assert fact.board_target == "amlogic-s19xp"
    assert fact.product_family == "s19xp"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert "no staging or write" in fact.notes


def test_install_support_fact_stock_amlogic_s19jxp_evidence_gap():
    """Covering test for the InstallSupportFact proof ref of
    ``stock-amlogic-s19jxp-evidence-gap`` (the fact previously cited this
    test name before the test existed — route-proof refs must resolve)."""

    facts = {fact.route_id: fact for fact in installer.iter_install_support_facts()}
    fact = facts["stock-amlogic-s19jxp-evidence-gap"]

    assert fact.source_firmware == "stock"
    assert fact.board_family == "amlogic"
    assert fact.board_target == "amlogic-s19jxp"
    assert fact.product_family == "s19jxp"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert "no staging or write" in fact.notes


@pytest.mark.parametrize(
    ("route_id", "product_family"),
    [
        ("amlogic-s21-stock-rootfs_window_lab", "s21"),
        ("amlogic-s21pro-stock-rootfs_window_lab", "s21pro"),
    ],
)
def test_install_support_facts_register_exact_amlogic_package_ready_routes(
    route_id, product_family
):
    facts = {fact.route_id: fact for fact in installer.iter_install_support_facts()}
    fact = facts[route_id]

    assert fact.source_firmware == "stock"
    assert fact.board_family == "amlogic"
    assert fact.board_target == "amlogic-stock"
    assert fact.product_family == product_family
    assert fact.planner_outcome == "supported"
    assert fact.install_method == "amlogic_rootfs_window"
    assert fact.proof_scope == "exact_target_lab_only"
    assert set(fact.required_capabilities) == {
        "auth-ssh",
        "root-ssh",
        "backup",
        "restore-verified",
        "persistent-install",
    }


def test_s19k_track2_registry_entry_is_a_non_authorizing_signpost():
    facts = {fact.route_id: fact for fact in installer.iter_install_support_facts()}

    runtime = facts["braiinsos-amlogic-s19k-runtime"]
    assert runtime.planner_outcome == "runtime-only"
    assert runtime.install_method == "runtime"

    persistent = facts["amlogic-s19k-stock-rootfs_window_lab"]
    assert persistent.product_family == "s19k"
    assert persistent.planner_outcome == "evidence-gap"
    assert persistent.install_method == ""
    assert "no rootfs-window writer is reachable" in persistent.notes


def test_create_install_plan_amlogic_s19xp_restore_verified_stays_evidence_gap(
    monkeypatch, tmp_path
):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(_stock_s19xp_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.150"),
            _am3_s19xp_package(),
            artifact_dir=str(_restore_verified_amlogic_artifacts(tmp_path)),
            accept_unsigned_package_lab_only=True,
        )
    )

    assert plan.source_firmware == "stock"
    assert plan.board_family == "amlogic"
    assert plan.board_target == "amlogic-s19xp"
    assert plan.route_id == "stock-amlogic-s19xp-evidence-gap"
    assert plan.planner_outcome == "blocked"
    assert plan.method is None
    assert "persistent-install" not in plan.available_capabilities
    assert any("policy-denied" in blocker for blocker in plan.blockers)


def test_create_install_plan_stock_layout_s19xp_hint_stays_evidence_gap(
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
            Miner(ip="203.0.113.150"),
            _am3_s19xp_package(),
            artifact_dir=str(_restore_verified_amlogic_artifacts(tmp_path)),
            accept_unsigned_package_lab_only=True,
        )
    )

    assert plan.board_target == "amlogic-stock"
    assert plan.route_id == "stock-amlogic-s19xp-evidence-gap"
    assert plan.planner_outcome == "blocked"
    assert plan.method is None
    assert "persistent-install" not in plan.available_capabilities
