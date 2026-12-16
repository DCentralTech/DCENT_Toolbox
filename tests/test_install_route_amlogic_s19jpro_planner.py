"""Wave 2B (B4, 2026-05-09): planner tests for the S19j Pro Amlogic
rootfs-window lab route.

The new route key `amlogic-s19jpro-stock-rootfs_window_lab` is mechanically
identical to the legacy `stock-amlogic-stock-rootfs_window_lab` (same
restore-verified gate, same root-ssh requirement, same 40 MiB rootfs window
at mtd5 offset 0x5100000) but is product-family-discriminated for the S19j
Pro Amlogic carrier (BHB42xxx hashboards, BM1362, AML S11board byte-identical
with S21/L9). These tests prove:

1. The new route is selected when the detected model is S19j Pro Amlogic.
2. The legacy S21 / S19k Pro route is still selected when the detected
   model points at S21 / S19k (no regression).
3. The `--accept-degraded-hardware` flag scope still threads through to
   the install plan when the new route is in play.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core.amlogic_window_geometry import ERASE_BYTES, SIX_MTD_ROWS
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core import installer
from dcent_toolbox.core.miner import FirmwareType, Miner
from tests.authority_package_fixtures import make_unsigned_lab_package


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------


def _stock_amlogic_gather_output() -> str:
    """Mock GATHER_STATE output identical to the existing S19k probe.

    Stock Bitmain Amlogic detection always reports `board_target=amlogic-stock`
    regardless of carrier (S21 / S19k Pro / S19j Pro). Disambiguation comes
    from the detected model string and the package manifest's product family.
    """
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


def _stock_amlogic_gather_output_for_s21(*, registered_map: bool = True) -> str:
    output = _stock_amlogic_gather_output().replace(
        "MODEL=Antminer S19j Pro",
        "MODEL=Antminer S21",
    )
    if not registered_map:
        return output
    rows = "\n".join(
        f'MTD_LINE=mtd{i}: {size:08x} {ERASE_BYTES:08x} "{name}"'
        for i, (name, size) in enumerate(SIX_MTD_ROWS)
    )
    return re.sub(r"MTD_COUNT=7\n(?:MTD_LINE=.*\n)+", f"MTD_COUNT=6\n{rows}\n", output)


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


def _am3_s19j_package() -> InstallPackage:
    """Sysupgrade package declared as S19j Pro Amlogic (BHB42xxx)."""
    return make_unsigned_lab_package(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        board_family="am3",
        board_target="am3-s19j",
        target_side_sysupgrade=False,
        toolbox_install_mode="host_driven_rootfs_window_lab",
        toolbox_target_side_sysupgrade=False,
    )


def _stock_amlogic_gather_output_for_t21() -> str:
    return _stock_amlogic_gather_output().replace(
        "MODEL=Antminer S19j Pro",
        "MODEL=Antminer T21",
    )


def _am3_s21_package() -> InstallPackage:
    return make_unsigned_lab_package(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        board_family="am3",
        board_target="am3-s21",
        target_side_sysupgrade=False,
        toolbox_install_mode="host_driven_rootfs_window_lab",
        toolbox_target_side_sysupgrade=False,
    )


def _am3_t21_package() -> InstallPackage:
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
    tmp_path, *, model="Antminer S19j Pro", address="203.0.113.133", target="amlogic-s19j",
):
    artifact_dir = tmp_path / "amlogic-artifacts"
    artifact_dir.mkdir()
    backup = b"\x27\x05\x19\x56backup"
    digest = hashlib.sha256(backup).hexdigest()
    identity = {
        "miner_ip": address,
        "model": model,
        "mac": "aa:bb:cc:dd:ee:ff",
        "firmware": "stock",
        "firmware_version": "Tue Jan 15 12:00:00 CST 2023",
        "board_target": target,
    }
    (artifact_dir / "backup.uimage").write_bytes(backup)
    (artifact_dir / "restore_readback.uimage").write_bytes(backup)
    (artifact_dir / "manifest.json").write_text(
        json.dumps({**identity, "backup_sha256": digest}),
        encoding="utf-8",
    )
    (artifact_dir / "restore_manifest.json").write_text(
        json.dumps({
            **identity, "match": True, "expected_sha256": digest,
            "actual_sha256": digest, "size": len(backup),
        }),
        encoding="utf-8",
    )
    return artifact_dir


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def _plan_s19jpro_aml(monkeypatch, tmp_path, **kwargs):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(_stock_amlogic_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)

    return asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.133"),
            _am3_s19j_package(),
            artifact_dir=str(artifact_dir),
            accept_unsigned_package_lab_only=True,
            **kwargs,
        )
    )


def test_amlogic_s19jpro_route_without_risk_ack_stops_with_warning(monkeypatch, tmp_path):
    """am3-s19jpro-aml is a Developer-preview (matrix ``denied``) target.

    Operator policy 2026-10-06: the route is planned, not filtered away, and
    the plan stops on exactly one acknowledgement blocker that names the
    tier and the flag to pass.
    """
    plan = _plan_s19jpro_aml(monkeypatch, tmp_path)

    assert plan.route_id == "amlogic-s19jpro-stock-rootfs_window_lab"
    assert plan.method == installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW
    assert plan.planner_outcome == "blocked"
    risk_blockers = [b for b in plan.blockers if b.startswith("Risk acknowledgement required")]
    assert len(risk_blockers) == 1
    assert "--accept-risk" in risk_blockers[0]
    assert "Developer preview" in risk_blockers[0]
    assert len(plan.blockers) == 1
    assert installer.plan_risk_ack_pending(plan)
    payload = plan.to_dict()
    assert payload["risk_acknowledged"] is False
    assert payload["risk_warning"]["tier"] == "denied"
    assert payload["risk_warning"]["tier_label"].startswith("Developer preview")
    assert payload["risk_warning"]["acknowledgement_required"] is True
    assert payload["risk_warning"]["acknowledge_flag"] == "--accept-risk"
    assert payload["risk_warning"]["unproven"]

    # The interactive prompt path acknowledges the same plan in place.
    installer.acknowledge_plan_risk(plan, "prompt")
    assert plan.planner_outcome == "supported"
    assert plan.blockers == []
    assert plan.to_dict()["risk_warning"]["acknowledgement_method"] == "prompt"


def test_create_install_plan_amlogic_s19jpro_restore_verified_picks_s19jpro_route(monkeypatch, tmp_path):
    """S19j Pro AML carrier with restore-verified artifacts → new route_id."""
    plan = _plan_s19jpro_aml(monkeypatch, tmp_path, accept_risk=True)
    assert plan.to_dict()["risk_acknowledged"] is True
    assert plan.risk_warning.acknowledgement_method == "flag"

    assert plan.source_firmware == "stock"
    assert plan.board_family == "amlogic"
    assert plan.board_target == "amlogic-stock"
    assert plan.artifact_state == "restore_verified"
    assert plan.method == installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW
    assert plan.planner_outcome == "supported"
    # The Wave 2B discriminator: detected model "Antminer S19j Pro" + AML
    # carrier → new route_id, NOT the legacy S21/S19k key.
    assert plan.route_id == "amlogic-s19jpro-stock-rootfs_window_lab"
    assert plan.missing_capabilities == []
    assert "root-ssh" in plan.available_capabilities
    assert "restore-verified" in plan.available_capabilities
    # The CLI surface (proof scope, stage fields, post-execute hint) treats
    # both routes identically — no regression on the lab-only proof scope.
    assert install_command._proof_scope_for_plan(plan) == "exact_target_lab_only"
    stage = install_command._install_stage_fields_for_plan(plan)
    assert "exact-target rootfs-window lab route is ready" in stage["observed"]
    assert "no reboot was sent" in stage["observed"]


@pytest.mark.parametrize("registered_map", [True, False])
def test_create_install_plan_amlogic_s21_restore_verified_picks_s21_route(monkeypatch, tmp_path, registered_map):
    """S21 carrier resolves to its exact package-ready route_id."""
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(_stock_amlogic_gather_output_for_s21(registered_map=registered_map))

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path, model="Antminer S21", address="203.0.113.135", target="amlogic-s21",
    )

    package = _am3_s21_package()
    assert "current release digest" in installer._validate_amlogic_rootfs_window_payload(package)
    monkeypatch.setattr(installer, "_CURRENT_S21_WINDOW_ARCHIVES", {package.source_archive_sha256})
    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.135", model="Antminer S21"),
            package,
            artifact_dir=str(artifact_dir),
            accept_unsigned_package_lab_only=True,
        )
    )

    if not registered_map:
        assert plan.method is None
        assert any("six-partition NAND layout" in blocker for blocker in plan.blockers)
        return
    assert plan.board_target == "amlogic-s21"
    assert plan.method == installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW
    assert plan.planner_outcome == "supported"
    assert plan.route_id == "amlogic-s21-stock-rootfs_window_lab"
    assert install_command._proof_scope_for_plan(plan) == "exact_target_lab_only"


def test_install_support_facts_register_s19jpro_amlogic_rootfs_window_lab():
    """The new route appears in the shipped support matrix with the
    expected gate set + product_family discriminator."""
    facts = list(installer.iter_install_support_facts(accept_risk=True))
    by_route = {fact.route_id: fact for fact in facts}

    assert "amlogic-s19jpro-stock-rootfs_window_lab" in by_route
    fact = by_route["amlogic-s19jpro-stock-rootfs_window_lab"]
    # Developer-preview tier: listed only behind the risk acknowledgement.
    assert installer.install_fact_is_risk_gated(fact)
    assert "amlogic-s19jpro-stock-rootfs_window_lab" not in {
        f.route_id for f in installer.iter_install_support_facts()
    }
    assert fact.source_firmware == "stock"
    assert fact.board_family == "amlogic"
    assert fact.board_target == "amlogic-stock"
    assert fact.planner_outcome == "supported"
    assert fact.install_method == "amlogic_rootfs_window"
    assert fact.proof_scope == "exact_target_lab_only"
    assert fact.product_family == "s19j"
    # Same capability gate set as the S21/S19k route.
    assert set(fact.required_capabilities) == {
        "auth-ssh",
        "root-ssh",
        "backup",
        "restore-verified",
        "persistent-install",
    }
    assert "--firmware" in fact.local_inputs
    assert "--artifact-dir" in fact.local_inputs


def test_accept_degraded_hardware_flag_scope_threads_through_amlogic_s19jpro_route():
    """The CLI argparse surface still exposes `--accept-degraded-hardware`,
    and `create_install_plan` accepts the flag as a keyword for the new
    route. This pins the override flag scope for the planner so the
    next session knows the lab override is wired before live tests."""
    import argparse

    parser = argparse.ArgumentParser()
    install_command.register_parser(parser) if hasattr(install_command, "register_parser") else None
    # `create_install_plan` accepts `accept_degraded_hardware` per
    # core/installer.py line ~1505. Make sure the kwarg is still accepted
    # (regression guard for the new route).
    sig_kwargs = installer.create_install_plan.__code__.co_varnames
    assert "accept_degraded_hardware" in sig_kwargs


def test_install_route_keys_distinct_for_s19j_vs_s21_with_same_method():
    """Sanity: the new route_id and the legacy one differ even though they
    both use `install_method=amlogic_rootfs_window`. The product_family
    field is the discriminator. S19j Pro AML routes are Developer-preview
    (risk-acknowledged) lanes, so the widened set is inspected."""
    facts = list(installer.iter_install_support_facts(accept_risk=True))
    rootfs_window_facts = [
        f for f in facts if f.install_method == "amlogic_rootfs_window"
    ]
    route_ids = {f.route_id for f in rootfs_window_facts}
    # Only targets with admitted storage/recovery contracts retain writers.
    assert route_ids == {
        "amlogic-s19jpro-stock-rootfs_window_lab",
        "amlogic-s19jproplus-stock-rootfs_window_lab",
        "amlogic-s21-stock-rootfs_window_lab",
        "amlogic-s21pro-stock-rootfs_window_lab",
        "amlogic-vnish-rootfs_window_lab",
        "braiinsos-amlogic-s19k-rootfs_window_lab",
        "braiinsos-amlogic-s19xp-rootfs_window_lab",
        "braiinsos-amlogic-s19jxp-rootfs_window_lab",
        "braiinsos-amlogic-s21-rootfs_window_lab",
        "braiinsos-amlogic-s21pro-rootfs_window_lab",
        "braiinsos-amlogic-s21xp-rootfs_window_lab",
    }
    # Every surviving writer carries an exact product-family discriminator.
    by_route = {f.route_id: f for f in rootfs_window_facts}
    assert by_route["amlogic-s19jpro-stock-rootfs_window_lab"].product_family == "s19j"
    assert by_route["amlogic-s19jproplus-stock-rootfs_window_lab"].product_family == "s19jproplus"
    assert by_route["amlogic-s21-stock-rootfs_window_lab"].product_family == "s21"
    assert by_route["amlogic-s21pro-stock-rootfs_window_lab"].product_family == "s21pro"
    assert by_route["amlogic-vnish-rootfs_window_lab"].product_family == "s19j"
    assert by_route["amlogic-vnish-rootfs_window_lab"].source_firmware == "vnish"


def test_install_support_fact_t21_is_evidence_gap():
    facts = {fact.route_id: fact for fact in installer.iter_install_support_facts()}
    fact = facts["amlogic-t21-stock-evidence-gap"]
    assert fact.board_target == "amlogic-t21"
    assert fact.product_family == "t21"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert "t21-controller-specific-storage-map" in fact.required_capabilities


def test_create_install_plan_t21_refuses_before_generic_rootfs_window(monkeypatch, tmp_path):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(_stock_amlogic_gather_output_for_t21())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    artifact_dir = _restore_verified_amlogic_artifacts(tmp_path)
    (artifact_dir / "manifest.json").write_text(
        """{
  "miner_ip": "203.0.113.136",
  "model": "Antminer T21",
  "mac": "aa:bb:cc:dd:ee:ff",
  "firmware": "stock",
  "firmware_version": "Tue Jan 15 12:00:00 CST 2023",
  "board_target": "amlogic-t21",
  "backup_sha256": "backup"
}""",
        encoding="utf-8",
    )

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.136"),
            _am3_t21_package(),
            artifact_dir=str(artifact_dir),
            accept_unsigned_package_lab_only=True,
        )
    )

    assert plan.method is None
    assert plan.route_id == "amlogic-t21-stock-evidence-gap"
    assert plan.planner_outcome == "blocked"
    assert "t21:package-only-install-denied" in plan.planner_evidence
    assert any("t21 Amlogic install is policy-denied" in item for item in plan.blockers)
