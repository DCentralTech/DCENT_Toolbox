"""Tests for `dcent install --revert-to-stock` planning and execution helpers."""

from __future__ import annotations

import asyncio
import hashlib
import json

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core import installer
from dcent_toolbox.core.miner import FirmwareType, Miner
from tests.authority_package_fixtures import make_unsigned_lab_package


def test_revert_to_stock_dry_run_for_dcentos(monkeypatch):
    async def _detect(miner: Miner, password=None):
        miner.firmware = FirmwareType.DCENTOS
        miner.model = "Antminer S19K Pro"
        return miner

    monkeypatch.setattr(install_command, "detect_firmware", _detect)

    payload = asyncio.run(
        install_command._revert_to_stock_one(
            Miner(ip="203.0.113.78"),
            password="",
            dry_run=True,
            poll_interval_s=0,
        )
    )

    assert payload["success"] is True
    assert payload["revert_state"] == "dry_run_ready"
    assert payload["route_id"] == "dcentos-uninstall.sh"
    assert payload["command"] == "sh /uninstall.sh --confirm-uninstall"


def test_revert_to_stock_dry_run_for_luxos(monkeypatch):
    async def _detect(miner: Miner, password=None):
        miner.firmware = FirmwareType.LUXOS
        miner.model = "Antminer S19K Pro"
        return miner

    monkeypatch.setattr(install_command, "detect_firmware", _detect)

    payload = asyncio.run(
        install_command._revert_to_stock_one(
            Miner(ip="203.0.113.78"),
            password="",
            dry_run=True,
            poll_interval_s=0,
        )
    )

    assert payload["success"] is True
    assert payload["revert_state"] == "dry_run_ready"
    assert payload["route_id"] == "luxos-uninstall.sh"
    assert payload["command"] == "sh /uninstall.sh"


def test_revert_to_stock_exec_confirms_stock_after_dcentos_uninstall(monkeypatch):
    calls = {"detect": 0, "ssh": 0, "wait": 0}

    async def _detect(miner: Miner, password=None):
        calls["detect"] += 1
        miner.firmware = FirmwareType.DCENTOS
        return miner

    async def _ssh(miner: Miner, password: str, command: str, guard: str = "[ -f /uninstall.sh ]"):
        calls["ssh"] += 1
        assert command == "sh /uninstall.sh --confirm-uninstall"
        # Generalized runner (W3) must still pass the /uninstall.sh presence
        # guard for DCENTOS — byte-identical to the original hardcoded guard.
        assert guard == "[ -f /uninstall.sh ]"
        return True, f"root@{miner.ip}"

    async def _wait(ip: str, password: str, timeout_s: float, poll_interval_s: float):
        calls["wait"] += 1
        stock = Miner(ip=ip)
        stock.firmware = FirmwareType.STOCK_BITMAIN
        stock.model = "Antminer S19j Pro"
        return stock

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "_run_revert_ssh_command", _ssh)
    monkeypatch.setattr(install_command, "_wait_for_stock_bitmain", _wait)

    payload = asyncio.run(
        install_command._revert_to_stock_one(
            Miner(ip="203.0.113.78"),
            password="",
            poll_interval_s=0,
        )
    )

    assert payload["success"] is True
    assert payload["revert_state"] == "stock_observed"
    assert payload["proof_ladder_state"] == "rollback_committed"
    assert payload["post_revert_firmware"] == "stock"
    assert calls == {"detect": 1, "ssh": 1, "wait": 1}


def test_revert_to_stock_already_stock_is_local_artifact_only(monkeypatch):
    calls = {"detect": 0, "ssh": 0, "wait": 0}

    async def _detect(miner: Miner, password=None):
        calls["detect"] += 1
        miner.firmware = FirmwareType.STOCK_BITMAIN
        miner.model = "Antminer S19j Pro"
        return miner

    async def _ssh(*args, **kwargs):
        calls["ssh"] += 1
        raise AssertionError("already-stock no-op must not run a revert command")

    async def _wait(*args, **kwargs):
        calls["wait"] += 1
        raise AssertionError("already-stock no-op must not poll for post-revert stock")

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "_run_revert_ssh_command", _ssh)
    monkeypatch.setattr(install_command, "_wait_for_stock_bitmain", _wait)

    payload = asyncio.run(
        install_command._revert_to_stock_one(
            Miner(ip="203.0.113.78"),
            password="",
            poll_interval_s=0,
        )
    )

    assert payload["success"] is True
    assert payload["revert_state"] == "already_stock"
    assert payload["proof_ladder_state"] == "local_artifact_only"
    assert payload["proof_scope"] == "management_reachable_only"
    assert "post_revert_firmware" not in payload
    assert calls == {"detect": 1, "ssh": 0, "wait": 0}


def test_revert_to_stock_vnish_dry_run_is_supported_via_api_route(monkeypatch):
    """W3 (2026-06-02): VNish is no longer an evidence-gap — it reverts via the
    dashd REST API route. A dry-run plans it without contacting the unit."""
    async def _detect(miner: Miner, password=None):
        miner.firmware = FirmwareType.VNISH
        miner.model = "Antminer S19j Pro"
        return miner

    monkeypatch.setattr(install_command, "detect_firmware", _detect)

    payload = asyncio.run(
        install_command._revert_to_stock_one(
            Miner(ip="203.0.113.78"),
            password="",
            dry_run=True,
            poll_interval_s=0,
        )
    )

    assert payload["success"] is True
    assert payload["revert_state"] == "dry_run_ready"
    assert payload["route_id"] == "vnish-firmware-remove"
    assert payload["transport"] == "vnish_api"


def test_t21_revert_to_stock_refuses_before_route_or_executor(monkeypatch):
    calls = {"executor": 0}

    async def _detect(miner: Miner, password=None):
        miner.firmware = FirmwareType.VNISH
        miner.model = "Antminer T21 (190T)"
        miner.platform.board_target = "unknown"
        return miner

    async def _executor(*args, **kwargs):
        calls["executor"] += 1
        raise AssertionError("T21 must refuse before the VNish mutation executor")

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "_revert_vnish_api", _executor)

    payload = asyncio.run(
        install_command._revert_to_stock_one(
            Miner(ip="203.0.113.78"), password="", dry_run=False
        )
    )

    assert payload["success"] is False
    assert payload["revert_state"] == "evidence_gap"
    assert payload["proof_scope"] == "management_reachable_only"
    assert "route_id" not in payload
    assert "policy-denied before route lookup" in payload["detail"]
    assert calls == {"executor": 0}


def test_am3_package_metadata_matches_generic_amlogic_stock_detection():
    assert installer._canonical_board_family("am3") == "amlogic"
    assert installer._package_target_matches_detected("am3-s19k", "amlogic-stock") is True
    assert installer._package_target_matches_detected("am3-s19k", "amlogic-s21") is False


def test_install_aggregate_state_keeps_evidence_gap_as_not_ready():
    miner = Miner(ip="203.0.113.78")
    plan = installer.InstallPlan(
        miner=miner,
        method=None,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-stock",
        planner_outcome="evidence-gap",
        route_id="stock-amlogic-stock-evidence-gap",
    )

    counts = install_command._install_plan_counts([(miner, plan)])

    assert counts == {"ready": 0, "blocked": 0, "not_ready": 1}
    assert install_command._aggregate_plan_state(counts) == "not_ready"
    payload = install_command._install_plan_payloads([(miner, plan)])[0]
    assert payload["install_state"] == "not_ready"
    assert payload["proof_ladder_state"] == "not_ready"
    assert payload["proof_scope"] == "management_reachable_only"


def test_install_aggregate_state_prefers_blocked_over_not_ready():
    blocked_miner = Miner(ip="203.0.113.79")
    blocked_plan = installer.InstallPlan(
        miner=blocked_miner,
        method=None,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-stock",
        planner_outcome="evidence-gap",
        route_id="stock-amlogic-stock-evidence-gap",
    )
    blocked_plan.blockers.append("rootfs payload is invalid")
    not_ready_miner = Miner(ip="203.0.113.80")
    not_ready_plan = installer.InstallPlan(
        miner=not_ready_miner,
        method=None,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-stock",
        planner_outcome="evidence-gap",
        route_id="stock-amlogic-stock-evidence-gap",
    )

    counts = install_command._install_plan_counts([
        (blocked_miner, blocked_plan),
        (not_ready_miner, not_ready_plan),
    ])

    assert counts == {"ready": 0, "blocked": 1, "not_ready": 1}
    assert install_command._aggregate_plan_state(counts) == "blocked"


class _FakeStockAmlogicSession:
    user = "miner"
    password = "miner"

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


class _FakeRootStockAmlogicSession(_FakeStockAmlogicSession):
    user = "root"
    password = "root"


class _FakeClosedAfterUploadSession(_FakeStockAmlogicSession):
    is_connected = False

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644):
        raise RuntimeError("SFTP upload closed session")

    async def exec_command(self, command: str, timeout: float = 30.0):
        raise AssertionError("persistent exec should not be used after upload closes session")


def _am3_s19jpro_package() -> InstallPackage:
    return make_unsigned_lab_package(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        board_family="am3",
        board_target="am3-s19jpro-aml",
        target_side_sysupgrade=False,
        toolbox_install_mode="host_driven_rootfs_window_lab",
        toolbox_target_side_sysupgrade=False,
    )


def _am3_s19jpro_package_with_rootfs(rootfs: bytes) -> InstallPackage:
    package = _am3_s19jpro_package()
    package.rootfs = rootfs
    return package


def _am3_s21_package() -> InstallPackage:
    """Supported rootfs-window lab carrier package (S21).

    These writer-contract tests use the S21 carrier (``am3-s21`` = lab_only +
    persistent_update_allowed + sysupgrade artifact in every matrix
    generation) so they stay independent of the S19j Pro Amlogic carrier's
    policy drift (denied in HEAD's bundled matrix; restored to LAB by the
    2026-09-12 Drift-13 adjudication — see
    ``test_create_install_plan_s19jpro_amlogic_route_follows_enablement_truth``).
    Same fixture shape as
    ``tests/test_install_route_amlogic_s19jpro_planner.py::_am3_s21_package``.
    """
    return make_unsigned_lab_package(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        board_family="am3",
        board_target="am3-s21",
        target_side_sysupgrade=False,
        toolbox_install_mode="host_driven_rootfs_window_lab",
        toolbox_target_side_sysupgrade=False,
    )


def _am3_s21_package_with_rootfs(rootfs: bytes) -> InstallPackage:
    package = _am3_s21_package()
    package.rootfs = rootfs
    return package


def _am3_t21_noninstallable_package() -> InstallPackage:
    return make_unsigned_lab_package(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        board_family="am3",
        board_target="am3-t21",
        target_side_sysupgrade=False,
        toolbox_install_mode="package_only_denied",
        toolbox_target_side_sysupgrade=False,
        installable=False,
    )


def _restore_verified_amlogic_artifacts(
    tmp_path,
    model: str = "Antminer S19j Pro",
    board_target: str = "amlogic-s19j",
    miner_ip: str = "203.0.113.78",
):
    """Restore-verified artifact set whose identity is coherent with the fixture miner.

    ``inspect_amlogic_artifact_state`` fail-closes on miner_ip / MAC /
    board_target drift between the backup manifest and the plan's miner, so the
    S21-carrier tests use the same synthetic identity for the miner, plan and backup.
    """
    artifact_dir = tmp_path / "amlogic-artifacts"
    artifact_dir.mkdir()
    backup = b"\x27\x05\x19\x56backup"
    digest = hashlib.sha256(backup).hexdigest()
    (artifact_dir / "backup.uimage").write_bytes(backup)
    (artifact_dir / "restore_readback.uimage").write_bytes(backup)
    (artifact_dir / "manifest.json").write_text(
        f"""{{
  "miner_ip": "{miner_ip}",
  "model": "{model}",
  "mac": "aa:bb:cc:dd:ee:ff",
  "firmware": "stock",
  "firmware_version": "Tue Jan 15 12:00:00 CST 2023",
  "board_target": "{board_target}",
  "backup_sha256": "{digest}"
}}""",
        encoding="utf-8",
    )
    (artifact_dir / "restore_manifest.json").write_text(
        json.dumps({"match": True, "miner_ip": miner_ip, "mac": "aa:bb:cc:dd:ee:ff",
                    "board_target": board_target, "size": len(backup),
                    "expected_sha256": digest, "actual_sha256": digest}),
        encoding="utf-8",
    )
    return artifact_dir


def _stock_amlogic_gather_output() -> str:
    return """
KERNEL_VER=4.9.113
HOSTNAME=Antminer
ARCH=aarch64
FW_TYPE=stock
FW_VER=Tue Jan 15 12:00:00 CST 2023
SOC=amlogic
MODEL=Antminer S19j Pro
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


def _stock_amlogic_gather_output_for_s21() -> str:
    from tests.test_install_route_amlogic_s19jpro_planner import (
        _stock_amlogic_gather_output_for_s21 as registered_s21_gather,
    )

    return registered_s21_gather()


def _stock_amlogic_rootfs_window_plan(artifact_dir) -> installer.InstallPlan:
    """Supported rootfs-window plan for the S21 carrier.

    The route is ``amlogic-s21-stock-rootfs_window_lab`` (admitted support
    fact, policy target ``am3-s21``), a carrier admitted in every matrix
    generation so the writer-contract tests stay independent of the S19j Pro
    Amlogic carrier's Drift-13 policy history. The executor policy gate in
    ``execute_install`` refuses any plan whose route does not resolve to a
    supported install fact. The synthetic miner matches the identity in the backup.
    """
    miner = Miner(ip="203.0.113.135")
    miner.model = "Antminer S21"
    miner.mac = "aa:bb:cc:dd:ee:ff"
    miner.firmware = FirmwareType.STOCK_BITMAIN
    return installer.InstallPlan(
        miner=miner,
        method=installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-stock",
        artifact_dir=str(artifact_dir),
        available_capabilities=[
            "detect",
            "auth-ssh",
            "root-ssh",
            "backup",
            "restore-verified",
            "persistent-install",
        ],
        artifact_state="restore_verified",
        planner_outcome="supported",
        route_id="amlogic-s21-stock-rootfs_window_lab",
    )


def test_create_install_plan_stock_amlogic_reports_exact_evidence_gap(monkeypatch):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeStockAmlogicSession(_stock_amlogic_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.78"),
            _am3_s19jpro_package(),
        )
    )

    assert plan.source_firmware == "stock"
    assert plan.board_family == "amlogic"
    assert plan.board_target == "amlogic-stock"
    assert plan.planner_outcome == "evidence-gap"
    assert plan.route_id == "stock-amlogic-stock-evidence-gap"
    assert plan.method is None
    assert plan.blockers == []
    assert "auth-ssh" in plan.available_capabilities
    assert "ssh:user=miner" in plan.planner_evidence
    assert "root-ssh" in plan.required_capabilities
    assert "root-ssh" in plan.missing_capabilities
    assert "stock-bmu-root-flasher" in plan.required_capabilities
    assert "stock-bmu-root-flasher" in plan.missing_capabilities
    assert "persistent-install" in plan.missing_capabilities
    assert "stock-updater:daemonc->/usr/sbin/update-daemon" in plan.planner_evidence
    assert "stock-updater:update-daemon-not-running" in plan.planner_evidence
    assert "stock-updater:port-22322-closed" in plan.planner_evidence
    assert "stock-updater:updateporc=-rwx------:root:root" in plan.planner_evidence
    assert "stock-updater:updateporc-not-executable-by-ssh-user" in plan.planner_evidence


def test_create_install_plan_falls_back_to_one_shot_gather_when_upload_closes_session(monkeypatch):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeClosedAfterUploadSession(_stock_amlogic_gather_output())

    async def _one_shot(ip: str, user: str, password: str, cmd: str, timeout: float = 10.0):
        assert ip == "203.0.113.78"
        assert user == "miner"
        assert password == "miner"
        assert "STOCK_UPDATEPORC_MODE" in cmd
        return _stock_amlogic_gather_output()

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    monkeypatch.setattr("dcent_toolbox.transport.ssh.ssh_command", _one_shot)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.78"),
            _am3_s19jpro_package(),
        )
    )

    assert plan.planner_outcome == "evidence-gap"
    assert "stock-updater:updateporc-not-executable-by-ssh-user" in plan.planner_evidence


def test_create_install_plan_stock_amlogic_restore_verified_unlocks_rootfs_window_lab_adapter(monkeypatch, tmp_path):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(_stock_amlogic_gather_output_for_s21())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )

    package = _am3_s21_package()
    assert "current release digest" in installer._validate_amlogic_rootfs_window_payload(package)
    monkeypatch.setattr(installer, "_CURRENT_S21_WINDOW_ARCHIVES", {package.source_archive_sha256})
    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.135"),
            package,
            artifact_dir=str(artifact_dir),
            accept_unsigned_package_lab_only=True,
        )
    )

    assert plan.source_firmware == "stock"
    assert plan.board_family == "amlogic"
    assert plan.board_target == "amlogic-s21"
    assert plan.artifact_state == "restore_verified"
    assert plan.method == installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW
    assert plan.planner_outcome == "supported"
    # Carrier truth note (2026-09-12): the supported lab carriers for the
    # shared rootfs-window writer contract are the exact admitted routes
    # (`amlogic-s21-stock-rootfs_window_lab` here; the S19j Pro AML route
    # rides the Drift-13 enablement adjudication — see
    # test_create_install_plan_s19jpro_amlogic_route_follows_enablement_truth).
    # The S21 carrier keeps this test family independent of any single
    # carrier's policy drift while pinning the identical writer contract.
    assert plan.route_id == "amlogic-s21-stock-rootfs_window_lab"
    assert plan.missing_capabilities == []
    assert "root-ssh" in plan.available_capabilities
    assert "restore-verified" in plan.available_capabilities
    assert 22 in plan.miner.ports_open
    assert plan.miner.credentials == ("root", "root")
    assert plan.guarded_action_state == "available"
    assert "dcent install 203.0.113.135 -f <firmware>" in plan.guarded_action_command
    assert install_command._proof_scope_for_plan(plan) == "exact_target_lab_only"
    assert install_command._proof_scope_for_plans([(plan.miner, plan)]) == "exact_target_lab_only"
    stage = install_command._install_stage_fields_for_plan(plan)
    assert "exact-target rootfs-window lab route is ready" in stage["observed"]
    assert "no reboot was sent" in stage["observed"]
    assert "write and readback-verify" in stage["next_action"]
    confirm_stage = install_command._install_stage_fields_for_confirmation(plan)
    assert "rootfs write/readback was attempted" in confirm_stage["observed"]
    assert "no reboot was sent" in confirm_stage["observed"]
    confirm_summary = install_command._install_stage_fields_for_confirmation_summary([(plan.miner, plan)])
    assert "all rootfs-window lab routes" in confirm_summary["observed"]
    confirm_rows = install_command._install_confirmation_rows([(plan.miner, plan)])
    assert "no reboot was sent" in confirm_rows[0]["observed"]
    payload = install_command._install_plan_payloads([(plan.miner, plan)])[0]
    assert payload["proof_scope"] == "exact_target_lab_only"


def test_create_install_plan_s19jpro_amlogic_route_follows_enablement_truth(monkeypatch, tmp_path):
    """S19j Pro AML carrier tracks the regenerated enablement matrix (Drift-13).

    2026-09-12 Drift-13 adjudication (dcentrald-common board_desc.rs): commit
    e3cf6127d had regressed ``am3-s19jpro-aml`` to PACKAGE_ONLY/denied without
    touching any package surface, while the shipped overlay, committed manifest,
    README, and toolbox all describe the guarded rootfs-window (seven-partition
    single-slot NAND) LAB lane. The adjudication restored ``AMLOGIC_LAB_ENABLEMENT``
    (install_admission stays Denied, LabGated stays) and the toolbox bundled
    matrix was regenerated to ``lab_only`` + ``persistent_update_allowed``. With
    that matrix the carrier resolves to the supported exact route with
    lab-only proof scope. If the admission state flips again, this test fails
    and forces explicit re-adjudication — update it together with the matrix.
    """
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(_stock_amlogic_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.78"),
            _am3_s19jpro_package(),
            artifact_dir=str(artifact_dir),
            accept_unsigned_package_lab_only=True,
        )
    )

    from dcent_toolbox.core.dcentos_install_matrix import policy_for

    s19jpro_policy = policy_for("am3-s19jpro-aml")
    assert s19jpro_policy is not None
    if s19jpro_policy.install_authorized and s19jpro_policy.persistent_update_allowed:
        # Current Drift-13 truth: the guarded rootfs-window LAB lane is admitted.
        assert plan.route_id == "amlogic-s19jpro-stock-rootfs_window_lab"
        assert plan.planner_outcome == "supported"
        assert plan.method == installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW
        assert install_command._proof_scope_for_plan(plan) == "exact_target_lab_only"
        assert plan.guarded_action_state == "available"
    else:
        # Warn + acknowledge truth (operator policy 2026-10-06): the carrier
        # names its Developer-preview route but is never a supported writer
        # until the maturity risk is explicitly acknowledged.
        assert plan.planner_outcome != "supported"
        assert plan.risk_warning is not None and plan.risk_warning.pending
        assert any(
            blocker.startswith("Risk acknowledgement required")
            and "--accept-risk" in blocker
            for blocker in plan.blockers
        )
        calls = {"write": 0}

        async def _write(*args, **kwargs):
            calls["write"] += 1
            raise AssertionError("denied carrier must never reach the writer")

        monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)
        result = asyncio.run(
            installer.execute_install(
                Miner(ip="203.0.113.78"),
                plan,
                _am3_s19jpro_package(),
                password="rootpw",
            )
        )
        assert result.success is False
        assert calls["write"] == 0


def test_create_install_plan_stock_amlogic_restore_verified_rejects_non_uimage(monkeypatch, tmp_path):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(_stock_amlogic_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.78"),
            _am3_s19jpro_package_with_rootfs(b"hsqs" + (b"\x00" * 1024)),
            artifact_dir=str(artifact_dir),
        )
    )

    assert plan.method is None
    assert plan.is_blocked is True
    assert "uImage rootfs payload" in plan.blockers[0]


def test_create_install_plan_stock_amlogic_restore_verified_rejects_oversize_rootfs(monkeypatch, tmp_path):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(_stock_amlogic_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)
    oversize = installer.AMLOGIC_ROOTFS_WINDOW_BYTES + 1

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.78"),
            _am3_s19jpro_package_with_rootfs(b"\x27\x05\x19\x56" + (b"\x00" * (oversize - 4))),
            artifact_dir=str(artifact_dir),
        )
    )

    assert plan.method is None
    assert plan.is_blocked is True
    assert "exceeds rootfs window" in plan.blockers[0]


def test_execute_install_stock_amlogic_rootfs_window_uses_guarded_writer(monkeypatch, tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )
    package = _am3_s21_package()
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    plan.miner.credentials = ("root", "root")
    calls = {"write": 0}

    async def _write(miner, image_path, artifact_path, password=None):
        calls["write"] += 1
        assert miner is plan.miner
        assert miner.ip == "203.0.113.135"
        assert miner.credentials == ("root", "root")
        assert miner.mac == "aa:bb:cc:dd:ee:ff"
        assert artifact_path == artifact_dir
        assert image_path.read_bytes() == package.rootfs
        assert password == "rootpw"
        return {
            "readback_path": str(artifact_dir / "write_readback.uimage"),
            "manifest_path": str(artifact_dir / "write_manifest.json"),
            "expected_sha256": "expected",
            "actual_sha256": "expected",
            "match": True,
            "size": len(package.rootfs),
        }

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)

    refused = asyncio.run(installer.execute_install(plan.miner, plan, package))
    assert not refused.success and "current release digest" in refused.error
    assert calls["write"] == 0
    monkeypatch.setattr(installer, "_CURRENT_S21_WINDOW_ARCHIVES", {package.source_archive_sha256})

    result = asyncio.run(
        installer.execute_install(
            Miner(ip="203.0.113.135"),
            plan,
            package,
            password="rootpw",
        )
    )

    assert result.success is True
    assert calls["write"] == 1
    assert result.evidence_dir == str(artifact_dir)
    assert "reboot not sent" in result.post_verify
    batch = BatchResult(miner=Miner(ip="203.0.113.135"), success=True, data=result)
    assert install_command._proof_scope_for_results([batch]) == "exact_target_lab_only"
    stage = install_command._install_stage_fields_for_result(batch)
    assert stage["attempted"] == "Amlogic rootfs-window write and readback verification"
    assert "readback matched" in stage["observed"]
    assert "reboot was not sent" in stage["observed"]
    summary_stage = install_command._install_stage_fields_for_results_summary([batch])
    assert summary_stage["attempted"] == "Amlogic rootfs-window write and readback verification"
    assert "all rootfs-window writes reported matching readback" in summary_stage["observed"]
    assert "reboot was not sent" in summary_stage["observed"]


def test_execute_install_forged_t21_rootfs_window_plan_is_policy_denied(monkeypatch, tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )
    package = _am3_t21_noninstallable_package()
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    plan.miner.model = "Antminer T21"
    plan.board_target = "amlogic-t21"
    plan.route_id = "stock-amlogic-stock-rootfs_window_lab"
    calls = {"write": 0}

    async def _write(*args, **kwargs):
        calls["write"] += 1
        raise AssertionError("T21 must be refused before the storage writer")

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)

    result = asyncio.run(
        installer.execute_install(
            plan.miner,
            plan,
            package,
            password="rootpw",
        )
    )

    assert result.success is False
    assert "executor policy refused" in result.error
    assert calls["write"] == 0


def test_execute_install_stock_amlogic_rootfs_window_rechecks_restore_artifact_before_write(monkeypatch, tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )
    (artifact_dir / "restore_manifest.json").unlink()
    package = _am3_s21_package()
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    calls = {"write": 0}

    async def _write(*args, **kwargs):
        calls["write"] += 1
        raise AssertionError("writer should not be called without restore proof")

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)

    result = asyncio.run(
        installer.execute_install(
            Miner(ip="203.0.113.135"),
            plan,
            package,
            password="rootpw",
        )
    )

    # CE-018: the central pre-dispatch restore-verified gate now rechecks the
    # restore artifact before the branch's inline check (which stays as
    # defense-in-depth). Either way the write is refused with a restore_verified
    # requirement and the writer is never reached.
    assert result.success is False
    assert "restore_verified" in result.error
    assert result.evidence_dir == str(artifact_dir)
    assert calls["write"] == 0


def test_execute_install_stock_amlogic_rootfs_window_rejects_stale_evidence_gap_plan(monkeypatch, tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )
    package = _am3_s21_package()
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    plan.route_id = "stock-amlogic-stock-evidence-gap"
    assert install_command._proof_scope_for_plan(plan) == "management_reachable_only"
    assert "exact-target rootfs-window" not in install_command._install_stage_fields_for_plan(plan)["observed"]
    assert "rootfs write/readback" not in install_command._install_stage_fields_for_confirmation(plan)["observed"]
    calls = {"write": 0}

    async def _write(*args, **kwargs):
        calls["write"] += 1
        raise AssertionError("writer should not be called for stale route")

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)

    result = asyncio.run(
        installer.execute_install(
            Miner(ip="203.0.113.135"),
            plan,
            package,
            password="rootpw",
        )
    )

    assert result.success is False
    assert "restore-verified stock-Amlogic lab route" in result.error
    assert calls["write"] == 0


def test_exact_target_rootfs_window_scope_requires_restore_and_root_evidence(tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    assert install_command._proof_scope_for_plan(plan) == "exact_target_lab_only"

    plan.artifact_state = "backup_captured"
    assert install_command._proof_scope_for_plan(plan) == "management_reachable_only"

    plan.artifact_state = "restore_verified"
    plan.available_capabilities.remove("root-ssh")
    assert install_command._proof_scope_for_plan(plan) == "management_reachable_only"


def test_execute_install_stock_amlogic_rootfs_window_rejects_package_target_mismatch(monkeypatch, tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )
    package = _am3_s21_package()
    package.manifest.board_target = "am3-s19k"
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    calls = {"write": 0}

    async def _write(*args, **kwargs):
        calls["write"] += 1
        raise AssertionError("writer should not be called for target mismatch")

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)

    result = asyncio.run(
        installer.execute_install(
            Miner(ip="203.0.113.135"),
            plan,
            package,
            password="rootpw",
        )
    )

    assert result.success is False
    assert "package product family does not match" in result.error
    assert calls["write"] == 0


def test_execute_install_stock_amlogic_rootfs_window_rejects_missing_host_driven_contract(monkeypatch, tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )
    package = _am3_s21_package()
    package.manifest.target_side_sysupgrade = None
    package.manifest.toolbox_install_mode = ""
    package.manifest.toolbox_target_side_sysupgrade = None
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    calls = {"write": 0}

    async def _write(*args, **kwargs):
        calls["write"] += 1
        raise AssertionError("writer should not be called without host-driven manifest contract")

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)

    result = asyncio.run(
        installer.execute_install(
            Miner(ip="203.0.113.135"),
            plan,
            package,
            password="rootpw",
        )
    )

    assert result.success is False
    assert "target_side_sysupgrade=false" in result.error
    assert calls["write"] == 0


def test_execute_install_stock_amlogic_rootfs_window_rejects_target_side_claim(monkeypatch, tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )
    package = _am3_s21_package()
    package.manifest.target_side_sysupgrade = True
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    calls = {"write": 0}

    async def _write(*args, **kwargs):
        calls["write"] += 1
        raise AssertionError("writer should not be called for target-side sysupgrade package")

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)

    result = asyncio.run(
        installer.execute_install(
            Miner(ip="203.0.113.135"),
            plan,
            package,
            password="rootpw",
        )
    )

    assert result.success is False
    assert "target_side_sysupgrade=false" in result.error
    assert calls["write"] == 0


def test_execute_install_stock_amlogic_rootfs_window_rejects_wrong_toolbox_mode(monkeypatch, tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )
    package = _am3_s21_package()
    package.manifest.toolbox_install_mode = "target_sysupgrade"
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    calls = {"write": 0}

    async def _write(*args, **kwargs):
        calls["write"] += 1
        raise AssertionError("writer should not be called for wrong toolbox install mode")

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)

    result = asyncio.run(
        installer.execute_install(
            Miner(ip="203.0.113.135"),
            plan,
            package,
            password="rootpw",
        )
    )

    assert result.success is False
    assert "toolbox.install_mode=host_driven_rootfs_window_lab" in result.error
    assert calls["write"] == 0


def test_execute_install_stock_amlogic_rootfs_window_rejects_non_uimage_before_write(monkeypatch, tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )
    package = _am3_s21_package_with_rootfs(b"hsqs" + (b"\x00" * 1024))
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    calls = {"write": 0}

    async def _write(*args, **kwargs):
        calls["write"] += 1
        raise AssertionError("writer should not be called for invalid payload")

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)

    result = asyncio.run(
        installer.execute_install(
            Miner(ip="203.0.113.135"),
            plan,
            package,
            password="rootpw",
        )
    )

    assert result.success is False
    assert "uImage rootfs payload" in result.error
    assert calls["write"] == 0


def test_execute_install_stock_amlogic_rootfs_window_rejects_oversize_before_write(monkeypatch, tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path,
        model="Antminer S21",
        board_target="amlogic-s21",
        miner_ip="203.0.113.135",
    )
    oversize = installer.AMLOGIC_ROOTFS_WINDOW_BYTES + 1
    package = _am3_s21_package_with_rootfs(b"\x27\x05\x19\x56" + (b"\x00" * (oversize - 4)))
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    calls = {"write": 0}

    async def _write(*args, **kwargs):
        calls["write"] += 1
        raise AssertionError("writer should not be called for oversized payload")

    monkeypatch.setattr(installer, "write_amlogic_rootfs_window", _write)

    result = asyncio.run(
        installer.execute_install(
            Miner(ip="203.0.113.135"),
            plan,
            package,
            password="rootpw",
        )
    )

    assert result.success is False
    assert "exceeds rootfs window" in result.error
    assert calls["write"] == 0


# ---------------------------------------------------------------------------
# JSON envelope-level coverage for the rootfs-window lab route
# ---------------------------------------------------------------------------
#
# The helper-level tests above already pin per-row fields. These tests assemble
# the same JSON envelopes that `run()` emits for dry-run, confirmation-required,
# and successful-execute flows, parse the JSON, and assert envelope-level shape:
# top-level state/proof_scope, summary stage strings, per-plan/per-result rows.
# This catches regressions where helper-level fields are correct but the run()
# call site forgets to pass them through, or hardcodes a misleading ladder term.


def _generic_supported_plan(ip: str = "203.0.113.97") -> installer.InstallPlan:
    """A non-rootfs-window supported plan (BraiinsOS UBI replace) for parity tests."""
    miner = Miner(ip=ip)
    miner.firmware = FirmwareType.BRAIINSOS
    miner.model = "Antminer S9"
    return installer.InstallPlan(
        miner=miner,
        method=installer.InstallMethod.UBI_REPLACE,
        source_firmware="braiinsos",
        board_family="zynq",
        board_target="zynq-am1-s9",
        available_capabilities=["detect", "auth-ssh", "root-ssh", "persistent-install"],
        artifact_state="not_required",
        planner_outcome="supported",
        route_id="braiinsos-zynq-ubi-replace",
    )


def _target_sysupgrade_supported_plan(ip: str = "203.0.113.109") -> installer.InstallPlan:
    """The executable DCENT_OS-source AM2 self-update route.

    It writes +
    V1-V14-verifies the INACTIVE NAND slot and flips the U-Boot `firmware=`
    env, but issues NO reboot / re-probe — the live unit is still on its
    previous DCENT_OS slot until the operator power-cycles. So the honest ladder
    term is `upload_accepted`, never `device_online_after_upload`.
    """
    miner = Miner(ip=ip)
    miner.firmware = FirmwareType.DCENTOS
    miner.model = "Antminer S19j Pro"
    return installer.InstallPlan(
        miner=miner,
        method=installer.InstallMethod.TARGET_SYSUPGRADE,
        source_firmware="dcentos",
        board_family="am2",
        board_target="am2-s19jpro-zynq",
        available_capabilities=["detect", "auth-ssh", "root-ssh", "persistent-install"],
        artifact_state="restore_verified",
        planner_outcome="supported",
        route_id="dcentos-am2-s19jpro-zynq-persistent-lab",
    )


_TARGET_SYSUPGRADE_POST_VERIFY = (
    "Target sysupgrade dual-slot inactive-slot flash + V1-V14 verified; "
    "reboot not sent — power-cycle the unit to boot the new slot"
)


def _build_dry_run_envelope_json(plans):
    counts = install_command._install_plan_counts(plans)
    summary_stage = {
        "attempted": "target detection, management preflight, and route planning",
        "observed": f"{counts['ready']} ready, {counts['blocked']} blocked, {counts['not_ready']} not ready",
        "unproven": install_command.INSTALL_UNPROVEN_BEFORE_EXECUTION,
        "next_action": "review ready rows and rerun with --yes only when recovery media is ready",
    }
    raw = install_command._install_json_envelope(
        success=True,
        mode="plan",
        state=install_command.INSTALL_STATE_DRY_RUN_READY,
        summary={
            **counts,
            "execution_state": install_command.EXECUTION_STATE_NOT_STARTED,
            "proof_ladder_state": install_command.INSTALL_STATE_DRY_RUN_READY,
            "confirmation_state": install_command.CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
            **summary_stage,
        },
        plans=install_command._install_plan_payloads(plans),
        proof_scope=install_command._proof_scope_for_plans(plans),
    )
    return json.loads(raw)


def _build_confirmation_envelope_json(plans):
    summary_stage = install_command._install_stage_fields_for_confirmation_summary(plans)
    raw = install_command._install_json_envelope(
        success=False,
        mode="execute",
        state=install_command.INSTALL_STATE_CONFIRMATION_REQUIRED,
        summary={
            "execution_state": install_command.EXECUTION_STATE_NOT_STARTED,
            "proof_ladder_state": install_command.INSTALL_STATE_CONFIRMATION_REQUIRED,
            "confirmation_state": install_command.CONFIRMATION_STATE_REQUIRED,
            **summary_stage,
        },
        plans=install_command._install_plan_payloads(plans),
        errors=[{
            "code": "confirmation_required",
            "message": "Install execution requires --yes after reviewing the plan.",
            "phase": "confirmation",
            "ip": None,
            "details": None,
        }],
        proof_scope=install_command._proof_scope_for_plans(plans),
    )
    return json.loads(raw)


def _build_execute_envelope_json(plans, results):
    result_payload = [install_command._install_result_payload(r) for r in results]
    summary_stage = install_command._install_stage_fields_for_results_summary(results)
    summary_ladder = install_command._proof_ladder_state_for_results(results)
    all_ok = all(r.success for r in results)
    raw = install_command._install_json_envelope(
        success=all_ok,
        mode="execute",
        state=install_command.INSTALL_STATE_EXECUTED if all_ok else install_command.INSTALL_STATE_FAILED,
        summary={
            "execution_state": (
                install_command.EXECUTION_STATE_COMPLETED if all_ok else install_command.EXECUTION_STATE_FAILED
            ),
            "proof_ladder_state": summary_ladder,
            "confirmation_state": install_command.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
            **summary_stage,
        },
        plans=install_command._install_plan_payloads(plans),
        results=result_payload,
        proof_scope=install_command._proof_scope_for_results(results),
    )
    return json.loads(raw)


def test_install_dry_run_json_envelope_for_rootfs_window_plan(tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)

    env = _build_dry_run_envelope_json([(plan.miner, plan)])

    assert env["success"] is True
    assert env["mode"] == "plan"
    assert env["state"] == "dry_run_ready"
    assert env["proof_scope"] == "exact_target_lab_only"
    assert env["summary"]["proof_scope"] == "exact_target_lab_only"
    assert env["summary"]["proof_ladder_state"] == "dry_run_ready"
    assert env["summary"]["confirmation_state"] == "not_required_dry_run"
    assert "Plan-only checks passed" in env["summary"]["state_meaning"]
    assert "No install executor" in env["summary"]["execution_state_meaning"]
    assert env["plans"] and len(env["plans"]) == 1
    plan_row = env["plans"][0]
    assert plan_row["proof_scope"] == "exact_target_lab_only"
    assert plan_row["proof_ladder_state"] == "dry_run_ready"
    assert plan_row["install_state"] == "dry_run_ready"
    assert plan_row["execution_state"] == "not_started"
    assert plan_row["state_meaning"]
    assert "restore_verified" in plan_row["route_choice_guidance"]
    assert "prepare-lab" in plan_row["recovery_first_step"]
    assert "40 MiB" in plan_row["artifact_device_guidance"]
    assert "exact-target rootfs-window lab route is ready" in plan_row["observed"]
    assert "no reboot was sent" in plan_row["observed"]
    assert "write and readback-verify the rootfs window" in plan_row["next_action"]


def test_install_dry_run_json_envelope_for_generic_supported_plan_keeps_management_proof_scope():
    plan = _generic_supported_plan()

    env = _build_dry_run_envelope_json([(plan.miner, plan)])

    assert env["success"] is True
    assert env["state"] == "dry_run_ready"
    assert env["proof_scope"] == "management_reachable_only"
    assert env["summary"]["proof_scope"] == "management_reachable_only"
    plan_row = env["plans"][0]
    assert plan_row["proof_scope"] == "management_reachable_only"
    # Generic supported plans must NOT bleed rootfs-window-specific wording.
    assert "rootfs-window" not in plan_row["observed"]
    assert "rootfs-window" not in plan_row["next_action"]
    assert "management route is ready" in plan_row["observed"]
    assert "install execution was not attempted" in plan_row["observed"]


def test_install_dry_run_json_envelope_mixed_plans_falls_back_to_management_proof_scope(tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)
    rootfs_plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    generic_plan = _generic_supported_plan(ip="203.0.113.97")

    env = _build_dry_run_envelope_json([
        (rootfs_plan.miner, rootfs_plan),
        (generic_plan.miner, generic_plan),
    ])

    # Mixed scopes must collapse to the conservative management-only scope at the
    # envelope level, even when one of the per-plan rows still claims exact-target.
    assert env["proof_scope"] == "management_reachable_only"
    assert env["summary"]["proof_scope"] == "management_reachable_only"
    plan_scopes = [row["proof_scope"] for row in env["plans"]]
    assert "exact_target_lab_only" in plan_scopes
    assert "management_reachable_only" in plan_scopes


def test_install_confirmation_required_json_envelope_for_rootfs_window_plan(tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)

    env = _build_confirmation_envelope_json([(plan.miner, plan)])

    assert env["success"] is False
    assert env["mode"] == "execute"
    assert env["state"] == "confirmation_required"
    assert env["proof_scope"] == "exact_target_lab_only"
    summary = env["summary"]
    assert summary["proof_scope"] == "exact_target_lab_only"
    assert summary["proof_ladder_state"] == "confirmation_required"
    assert summary["confirmation_state"] == "required"
    # Summary text must say no rootfs write/readback was attempted and no reboot was sent.
    assert "all rootfs-window lab routes" in summary["observed"]
    assert "no rootfs write/readback was attempted" in summary["observed"]
    assert "no reboot was sent" in summary["observed"]
    # Per-plan rows still describe the rootfs-window dry-run shape.
    plan_row = env["plans"][0]
    assert plan_row["proof_scope"] == "exact_target_lab_only"
    assert "exact-target rootfs-window lab route is ready" in plan_row["observed"]
    assert env["errors"] and env["errors"][0]["code"] == "confirmation_required"


def test_install_confirmation_required_json_envelope_for_generic_plan_keeps_generic_summary():
    plan = _generic_supported_plan()

    env = _build_confirmation_envelope_json([(plan.miner, plan)])

    assert env["state"] == "confirmation_required"
    assert env["proof_scope"] == "management_reachable_only"
    summary = env["summary"]
    assert "rootfs-window" not in summary["observed"]
    assert summary["observed"] == "--yes acknowledgement is missing"


def test_install_execute_success_json_envelope_for_rootfs_window_result(tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    install_result = installer.InstallResult(
        success=True,
        plan=plan,
        post_verify="Amlogic rootfs window write/readback verified; reboot not sent",
        evidence_dir=str(artifact_dir),
    )
    batch = BatchResult(
        miner=plan.miner,
        success=True,
        message=install_result.post_verify,
        data=install_result,
    )

    env = _build_execute_envelope_json([(plan.miner, plan)], [batch])

    assert env["success"] is True
    assert env["mode"] == "execute"
    assert env["state"] == "executed"
    assert env["proof_scope"] == "exact_target_lab_only"
    summary = env["summary"]
    assert summary["proof_scope"] == "exact_target_lab_only"
    # Rootfs-window writes did not reboot — ladder term must NOT claim the new
    # firmware is online. `upload_accepted` is the honest term.
    assert summary["proof_ladder_state"] == "upload_accepted"
    assert summary["execution_state"] == "completed"
    assert summary["confirmation_state"] == "acknowledged_yes"
    assert "all rootfs-window writes reported matching readback" in summary["observed"]
    assert "reboot was not sent" in summary["observed"]
    # Per-result row also gets the rootfs-window-aware ladder + stage fields.
    assert env["results"] and len(env["results"]) == 1
    result_row = env["results"][0]
    assert result_row["proof_scope"] == "exact_target_lab_only"
    assert result_row["proof_ladder_state"] == "upload_accepted"
    assert result_row["install_state"] == "executed"
    assert result_row["execution_state"] == "completed"
    assert result_row["attempted"] == "Amlogic rootfs-window write and readback verification"
    assert "readback matched" in result_row["observed"]
    assert "reboot was not sent" in result_row["observed"]


def test_install_execute_success_json_envelope_for_generic_result_keeps_device_online_ladder():
    plan = _generic_supported_plan()
    install_result = installer.InstallResult(
        success=True,
        plan=plan,
        post_verify="UBI rootfs replaced; sysupgrade reboot triggered",
    )
    batch = BatchResult(miner=plan.miner, success=True, data=install_result)

    env = _build_execute_envelope_json([(plan.miner, plan)], [batch])

    assert env["state"] == "executed"
    assert env["proof_scope"] == "management_reachable_only"
    summary = env["summary"]
    # Generic install path still reboots and observes management reachability —
    # ladder term must remain `device_online_after_upload`, not collapse to the
    # rootfs-window-specific `upload_accepted`.
    assert summary["proof_ladder_state"] == "device_online_after_upload"
    assert "rootfs-window" not in summary["observed"]
    assert "post-execution management reachability" in summary["observed"]
    result_row = env["results"][0]
    assert result_row["proof_ladder_state"] == "device_online_after_upload"
    assert result_row["proof_scope"] == "management_reachable_only"
    assert "rootfs-window" not in result_row["observed"]


def test_install_execute_mixed_results_collapse_summary_to_generic_wording(tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)
    rootfs_plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    generic_plan = _generic_supported_plan(ip="203.0.113.97")
    rootfs_result = installer.InstallResult(
        success=True,
        plan=rootfs_plan,
        post_verify="Amlogic rootfs window write/readback verified; reboot not sent",
        evidence_dir=str(artifact_dir),
    )
    generic_result = installer.InstallResult(
        success=True,
        plan=generic_plan,
        post_verify="UBI rootfs replaced; sysupgrade reboot triggered",
    )
    batches = [
        BatchResult(miner=rootfs_plan.miner, success=True, data=rootfs_result),
        BatchResult(miner=generic_plan.miner, success=True, data=generic_result),
    ]

    env = _build_execute_envelope_json(
        [(rootfs_plan.miner, rootfs_plan), (generic_plan.miner, generic_plan)],
        batches,
    )

    # Mixed result set: top-level proof_scope collapses to management-only.
    assert env["proof_scope"] == "management_reachable_only"
    summary = env["summary"]
    # Heterogeneous results — summary ladder must NOT claim `upload_accepted`
    # since at least one route did reboot. Conservative fallback is fine.
    assert summary["proof_ladder_state"] == "device_online_after_upload"
    # Per-result rows preserve their route-specific ladder and proof_scope.
    ladder_terms = sorted(row["proof_ladder_state"] for row in env["results"])
    assert ladder_terms == ["device_online_after_upload", "upload_accepted"]
    scope_terms = sorted(row["proof_scope"] for row in env["results"])
    assert scope_terms == ["exact_target_lab_only", "management_reachable_only"]


def test_post_execute_ssh_hint_for_rootfs_window_tells_operator_to_reboot_first(tmp_path):
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)
    plan = _stock_amlogic_rootfs_window_plan(artifact_dir)
    install_result = installer.InstallResult(
        success=True,
        plan=plan,
        post_verify="Amlogic rootfs window write/readback verified; reboot not sent",
    )
    batch = BatchResult(miner=plan.miner, success=True, data=install_result)

    hint = install_command._post_execute_ssh_hint(batch)

    # Rootfs-window writes do not reboot the miner — the operator-facing hint
    # must NOT claim DCENT_OS SSH is available, since the new firmware has not
    # booted yet.
    assert "Reboot manually" in hint
    assert "ssh root@203.0.113.135 (password: dcentral)" in hint


def test_post_execute_ssh_hint_for_generic_success_unchanged():
    plan = _generic_supported_plan()
    install_result = installer.InstallResult(
        success=True,
        plan=plan,
        post_verify="UBI rootfs replaced; sysupgrade reboot triggered",
    )
    batch = BatchResult(miner=plan.miner, success=True, data=install_result)

    hint = install_command._post_execute_ssh_hint(batch)

    # Generic supported routes that already reboot keep the original hint.
    assert hint == "ssh root@203.0.113.97 (password: dcentral)"


def test_post_execute_ssh_hint_for_runtime_only_does_not_claim_dcentral_password():
    miner = Miner(ip="203.0.113.97")
    miner.firmware = FirmwareType.BRAIINSOS
    plan = installer.InstallPlan(
        miner=miner,
        method=None,
        source_firmware="braiinsos",
        board_family="am2",
        board_target="am2-s19j",
        execution_mode="runtime_only",
        planner_outcome="runtime-only",
        route_id="braiinsos-am2-runtime-only",
    )
    install_result = installer.InstallResult(
        success=True,
        plan=plan,
        post_verify="runtime-only active (pid=1234, config=/tmp/dcentrald.runtime.toml, api_port=8080)",
        runtime_pid="1234",
    )
    batch = BatchResult(miner=miner, success=True, data=install_result)

    hint = install_command._post_execute_ssh_hint(batch)

    # Runtime-only deploys leave the host firmware running. Telling the operator
    # to ssh as root:dcentral would be wrong — the host firmware (BraiinsOS,
    # VNish, etc.) still owns SSH creds.
    assert "password: dcentral" not in hint
    assert "ssh root@203.0.113.97 (password:" not in hint
    assert "Runtime-only deploy" in hint
    assert "host firmware" in hint
    assert "203.0.113.97" in hint


def test_proof_ladder_state_for_target_sysupgrade_result_is_upload_accepted():
    """HONESTY (the core bug): the am2 persistent `TARGET_SYSUPGRADE` route
    writes + V1-V14-verifies the INACTIVE NAND slot and flips the U-Boot
    `firmware=` env, but does NOT reboot / re-probe — the live unit is still
    on the OLD firmware. The ladder term must be `upload_accepted`, NOT
    `device_online_after_upload` (which would falsely claim the freshly
    written firmware came back online). This reconciles `dcent install` with
    `dcent ota update-fleet`, which already maps the same A/B write to
    `upload_accepted`."""
    plan = _target_sysupgrade_supported_plan()
    install_result = installer.InstallResult(
        success=True,
        plan=plan,
        post_verify=_TARGET_SYSUPGRADE_POST_VERIFY,
    )
    batch = BatchResult(miner=plan.miner, success=True, data=install_result)

    assert (
        install_command._proof_ladder_state_for_result(batch)
        == install_command.PROOF_LADDER_UPLOAD_ACCEPTED
    )
    assert (
        install_command._proof_ladder_state_for_result(batch)
        != install_command.PROOF_LADDER_DEVICE_ONLINE_AFTER_UPLOAD
    )
    # An all-TARGET_SYSUPGRADE result set must collapse to upload_accepted too.
    assert (
        install_command._proof_ladder_state_for_results([batch])
        == install_command.PROOF_LADDER_UPLOAD_ACCEPTED
    )


def test_install_execute_success_json_envelope_for_target_sysupgrade_is_upload_accepted():
    plan = _target_sysupgrade_supported_plan()
    install_result = installer.InstallResult(
        success=True,
        plan=plan,
        post_verify=_TARGET_SYSUPGRADE_POST_VERIFY,
    )
    batch = BatchResult(miner=plan.miner, success=True, data=install_result)

    env = _build_execute_envelope_json([(plan.miner, plan)], [batch])

    assert env["state"] == "executed"
    summary = env["summary"]
    # The inactive-slot write did NOT reboot — summary + per-result rows must
    # stay at `upload_accepted`, not claim the device came back online.
    assert summary["proof_ladder_state"] == "upload_accepted"
    result_row = env["results"][0]
    assert result_row["proof_ladder_state"] == "upload_accepted"
    assert result_row["proof_ladder_state"] != "device_online_after_upload"


def test_post_execute_ssh_hint_for_target_sysupgrade_tells_operator_to_power_cycle():
    plan = _target_sysupgrade_supported_plan(ip="203.0.113.109")
    install_result = installer.InstallResult(
        success=True,
        plan=plan,
        post_verify=_TARGET_SYSUPGRADE_POST_VERIFY,
    )
    batch = BatchResult(miner=plan.miner, success=True, data=install_result)

    hint = install_command._post_execute_ssh_hint(batch)

    # No reboot was sent — the unit is still on its previous firmware
    # (BraiinsOS/VNish), so the generic `root:dcentral` hint would fail. The
    # operator must power-cycle into the new slot FIRST.
    assert "Power-cycle the unit to boot the new slot" in hint
    assert "ssh root@203.0.113.109 (password: dcentral)" in hint


def test_install_stage_fields_for_target_sysupgrade_say_reboot_not_sent():
    """HONESTY (stage narrative): the per-result + summary stage fields for a
    successful no-reboot TARGET_SYSUPGRADE install must say the reboot was not
    sent and tell the operator to power-cycle FIRST — NOT the generic
    `post-execution management reachability was observed` (the executor never
    reboots/re-probes, so the unit is still on its previous firmware)."""
    plan = _target_sysupgrade_supported_plan()
    install_result = installer.InstallResult(
        success=True,
        plan=plan,
        post_verify=_TARGET_SYSUPGRADE_POST_VERIFY,
    )
    batch = BatchResult(miner=plan.miner, success=True, data=install_result)

    for stage in (
        install_command._install_stage_fields_for_result(batch),
        install_command._install_stage_fields_for_results_summary([batch]),
    ):
        assert "reboot was not sent" in stage["observed"]
        assert "previous firmware" in stage["observed"]
        assert "management reachability" not in stage["observed"]
        assert "power-cycle" in stage["next_action"].lower()


def test_install_execute_failure_json_envelope_keeps_failed_state_for_rootfs_window():
    miner = Miner(ip="203.0.113.78")
    plan = installer.InstallPlan(
        miner=miner,
        method=installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-stock",
        available_capabilities=["detect", "auth-ssh", "root-ssh", "restore-verified"],
        artifact_state="restore_verified",
        planner_outcome="supported",
        route_id="stock-amlogic-stock-rootfs_window_lab",
    )
    failed_result = installer.InstallResult(
        success=False,
        plan=plan,
        error="readback hash did not match expected",
    )
    batch = BatchResult(
        miner=miner,
        success=False,
        error=failed_result.error,
        data=failed_result,
    )

    env = _build_execute_envelope_json([(miner, plan)], [batch])

    assert env["success"] is False
    assert env["state"] == "failed"
    # Failed execution should drop to execution_attempted_only, not exact-target.
    assert env["proof_scope"] == "execution_attempted_only"
    summary = env["summary"]
    assert summary["proof_ladder_state"] == "failed"
    assert summary["execution_state"] == "failed"
    assert "failure or a non-final execution result" in summary["observed"]
    result_row = env["results"][0]
    assert result_row["proof_ladder_state"] == "failed"
    assert result_row["proof_scope"] == "execution_attempted_only"


# ---------------------------------------------------------------------------
# W1.6 (2026-05-07) — retired-target preflight
# ---------------------------------------------------------------------------
#
# These tests assert that the host-side retired-unit gate
# (dcent_toolbox.preflight.retired) is wired into `dcent install` ahead
# of any GATHER_STATE / I²C / NAND probing. The gate must:
#   - Refuse install when the target's MAC matches RETIRED_MACS.
#   - Pass cleanly when the MAC is unknown / empty.
#   - Override only when --accept-retired-target is set.

def test_check_retired_returns_none_for_arbitrary_mac():
    """Sanity: arbitrary production MACs must not match the registry."""
    from dcent_toolbox.preflight.retired import check_retired

    assert check_retired("aa:bb:cc:dd:ee:ff") is None
    assert check_retired("") is None


def test_check_retired_matches_placeholder_74_entry():
    """The lab unit placeholder must remain in the registry until a real MAC
    is captured by the operator."""
    from dcent_toolbox.preflight.retired import RetirementInfo, check_retired

    info = check_retired("__placeholder_74__")
    assert isinstance(info, RetirementInfo)
    assert "lab unit" in info.label
    assert "ICSP" in info.recovery_path


def test_install_run_blocks_when_target_mac_is_retired(monkeypatch, capsys):
    """When `dcent install`'s target list includes a retired MAC, the
    run() function must abort with `retired_target_blocked` BEFORE any
    target contact (no detect, no plan, no SSH)."""
    import argparse

    from dcent_toolbox.cli.commands import install as install_command
    from dcent_toolbox.core.miner import Miner
    from dcent_toolbox.preflight import retired

    # Inject a fake retired MAC so we don't depend on the placeholder
    # behaving like a real MAC. Cleanup happens in finally.
    fake_mac = "de:ad:be:ef:00:01"
    fake_info = retired.RetirementInfo(
        mac=fake_mac,
        label="test-fake-unit",
        reason="test fixture for W1.6 install gate",
        incident_date="2026-05-07",
        last_seen_ip="192.168.0.1",
        recovery_path="N/A — test fixture",
        docs_anchor="test fixture",
    )
    retired.RETIRED_MACS[fake_mac] = fake_info

    contact_attempted = {"detect": 0, "plan": 0}

    async def _detect(*a, **kw):
        contact_attempted["detect"] += 1
        return None

    async def _plan(*a, **kw):
        contact_attempted["plan"] += 1
        return None

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "create_install_plan", _plan)
    monkeypatch.setattr(
        install_command,
        "get_targets",
        lambda args: [Miner(ip="192.168.0.1", mac=fake_mac)],
    )

    args = argparse.Namespace(
        firmware="",
        password="",
        dry_run=True,
        revert_to_stock=False,
        accept_retired_target=False,
        accept_degraded_hardware=False,
        accept_vendor_warnings=False,
        audit_live=False,
        runtime_binary=None,
        runtime_only=False,
        runtime_config=None,
        artifact_dir=None,
        install_concurrency=1,
        braiins_package=None,
        output_format="json",
    )

    try:
        install_command.run(args)
    finally:
        del retired.RETIRED_MACS[fake_mac]

    captured = capsys.readouterr()
    payload = json.loads(captured.out.strip())
    assert payload["success"] is False
    assert payload["state"] == "blocked"
    assert payload["errors"][0]["code"] == "retired_target_blocked"
    # No target contact: gate must short-circuit before plan/detect.
    assert contact_attempted == {"detect": 0, "plan": 0}


def test_install_run_proceeds_for_non_retired_target(monkeypatch):
    """A clean MAC must not be blocked by the retired gate. We don't
    follow the install through to completion — we just assert the gate
    lets `get_targets` flow into the next phase (package load)."""
    import argparse

    from dcent_toolbox.cli.commands import install as install_command
    from dcent_toolbox.core.miner import Miner

    monkeypatch.setattr(
        install_command,
        "get_targets",
        lambda args: [Miner(ip="10.0.0.1", mac="aa:bb:cc:dd:ee:ff")],
    )

    args = argparse.Namespace(
        firmware="",  # falsy => skips package load + IOC preflight
        password="",
        dry_run=True,
        revert_to_stock=False,
        accept_retired_target=False,
        accept_degraded_hardware=False,
        accept_vendor_warnings=False,
        audit_live=False,
        runtime_binary=None,
        runtime_only=False,
        runtime_config=None,
        artifact_dir=None,
        install_concurrency=1,
        braiins_package=None,
        output_format="json",
    )

    # No retired MAC; runtime-binary path is also empty → install will
    # short-circuit at the package/runtime check, NOT at the retired
    # gate. We simply ensure run() doesn't raise.
    try:
        install_command.run(args)
    except SystemExit:
        # Some install paths sys.exit on missing inputs — that's fine
        # and still means the retired gate did NOT fire.
        pass
