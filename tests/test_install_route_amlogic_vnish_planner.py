"""Phase v2-2A (2026-05-15): planner + executor tests for the
VNish-on-Amlogic rootfs-window lab route.

The route key ``amlogic-vnish-rootfs_window_lab`` is the toolbox-side
wiring of the W15.D HAL adapter
(``dcentrald-hal::platform::amlogic::{vnish_state,vnish_cold_boot}``).
the project docs Wave 15 documented it as "wired" but the toolbox had zero
references — the preparedness-sweep-v2 toolbox audit §4.2 flagged this
as the biggest install-rail gap.

Mechanically identical to the existing
``amlogic-s19jpro-stock-rootfs_window_lab`` route (same writer
``write_amlogic_rootfs_window``, same mtd5 offset 0x5100000, same 40
MiB rootfs window, same no-auto-reboot proof scope) plus two extra
gates:

1. The firmware-state probe must detect ``VnishCgminer`` (canonical
   W15.D HAL detection: ``/usr/bin/cgminer`` AND ``/etc/init.d/S11board``
   both present on the live miner).
2. The operator must pass ``--accept-vnish-aml-rootfs-window``.

Plus the same base gates as stock: restore-verified Amlogic artifact +
root SSH + uImage rootfs that fits the 40 MiB window + supported
planner outcome.

These tests prove:

A. The new fact is registered in :func:`iter_install_support_facts`
   with the expected discriminator + capability gate set.
B. The new route is selected when ALL gates are met (VnishCgminer
   detected + flag + restore-verified + root-ssh + valid package).
C. Each gate is load-bearing: dropping any one returns the
   ``vnish-amlogic-s19j-evidence-gap`` fact (unchanged legacy
   behavior — no silent flash without the gates).
D. The executor's ``_validate_amlogic_rootfs_window_route`` correctly
   accepts the vnish route_id and enforces the VnishCgminer + flag
   gates at execute-time.
E. The stock-Amlogic routes are unchanged (regression guard).
F. The CLI exposes ``--accept-vnish-aml-rootfs-window`` and
   ``create_install_plan`` accepts the kwarg.

See internal development notes
§4.2 and dcentos/dcentrald/dcentrald-hal/src/platform/amlogic/vnish_state.rs.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core import installer
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.miner import Miner
from tests.authority_package_fixtures import make_unsigned_lab_package


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------


def _vnish_amlogic_gather_output(*, cgminer: bool = True, s11board: bool = True) -> str:
    """Mock GATHER_STATE output for a VNish-on-Amlogic S19j Pro.

    ``cgminer`` and ``s11board`` independently flip whether the
    W15.D firmware-state markers appear, so each gate can be tested
    in isolation.
    """
    vnish_detected = "yes" if (cgminer and s11board) else "no"
    return f"""
KERNEL_VER=4.9.113
HOSTNAME=Antminer
ARCH=aarch64
FW_TYPE=vnish
FW_VER=1.2.7
SOC=amlogic
MODEL=Antminer S19j Pro
MAC=aa:bb:cc:dd:ee:f0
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
TMP_FREE_KB=180000
RAM_MB=1024
NAND_BLOCK0=ok
VNISH_CGMINER_DETECTED={vnish_detected}
GATHER_DONE
"""


class _FakeRootVnishAmlogicSession:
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


class _FakeNonRootVnishAmlogicSession(_FakeRootVnishAmlogicSession):
    user = "miner"
    password = "miner"


def _am3_s19j_vnish_package() -> InstallPackage:
    """Sysupgrade package declared as S19j Pro Amlogic (BHB42xxx)."""
    return make_unsigned_lab_package(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        board_family="am3",
        board_target="am3-s19j",
        target_side_sysupgrade=False,
        toolbox_install_mode="host_driven_rootfs_window_lab",
        toolbox_target_side_sysupgrade=False,
    )


def _restore_verified_vnish_amlogic_artifacts(tmp_path):
    artifact_dir = tmp_path / "vnish-amlogic-artifacts"
    artifact_dir.mkdir()
    backup = b"\x27\x05\x19\x56backup"
    digest = hashlib.sha256(backup).hexdigest()
    identity = {
        "miner_ip": "203.0.113.140",
        "model": "Antminer S19j Pro",
        "mac": "aa:bb:cc:dd:ee:f0",
        "firmware": "vnish",
        "firmware_version": "1.2.7",
        "board_target": "amlogic-s19j",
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


def _patch_ssh_for(monkeypatch, session_factory):
    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return session_factory()

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)


# ---------------------------------------------------------------------------
# A. Support-fact registration
# ---------------------------------------------------------------------------


def test_install_support_facts_register_amlogic_vnish_rootfs_window_lab():
    """The new fact appears in the support matrix with the expected
    discriminator (s19j) + the two extra capability gates over the
    stock route.

    am3-s19jpro-aml is a Developer-preview (matrix ``denied``) target, so
    the lane is listed only in the risk-acknowledged set (operator policy
    2026-10-06: warn + explicit acknowledge, never silently filtered)."""
    facts = list(installer.iter_install_support_facts(accept_risk=True))
    by_route = {fact.route_id: fact for fact in facts}

    assert "amlogic-vnish-rootfs_window_lab" in by_route
    fact = by_route["amlogic-vnish-rootfs_window_lab"]
    assert installer.install_fact_is_risk_gated(fact)
    assert fact.source_firmware == "vnish"
    assert fact.board_family == "amlogic"
    # See `installer.iter_install_support_facts` comment block — VNish
    # preserves the stock 7-partition layout, so the toolbox detects it
    # as `amlogic-stock`.
    assert fact.board_target == "amlogic-stock"
    assert fact.planner_outcome == "supported"
    assert fact.install_method == "amlogic_rootfs_window"
    assert fact.proof_scope == "exact_target_lab_only"
    assert fact.product_family == "s19j"
    # The base capability set is identical to the stock route plus the
    # `vnish-cgminer-detected` firmware-state gate.
    assert set(fact.required_capabilities) == {
        "auth-ssh",
        "root-ssh",
        "backup",
        "restore-verified",
        "vnish-cgminer-detected",
        "persistent-install",
    }
    assert "--firmware" in fact.local_inputs
    assert "--artifact-dir" in fact.local_inputs
    # SSH transport only — no SD recovery / HTTP path.
    assert fact.transports == ("ssh",)


def test_install_support_facts_rootfs_window_routes_are_distinct():
    """All admitted rootfs-window routes share the writer but have
    distinct route_ids + product_family / source_firmware
    discriminators. Sanity guard against drift."""
    facts = list(installer.iter_install_support_facts(accept_risk=True))
    rootfs_window_facts = [
        f for f in facts if f.install_method == "amlogic_rootfs_window"
    ]
    by_route = {f.route_id: f for f in rootfs_window_facts}
    assert set(by_route) == {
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
    # Source-firmware and product-family discriminators separate the facts.
    assert by_route["amlogic-vnish-rootfs_window_lab"].source_firmware == "vnish"
    assert by_route["amlogic-s19jpro-stock-rootfs_window_lab"].source_firmware == "stock"


# ---------------------------------------------------------------------------
# B. Planner happy path — all gates met → vnish route selected
# ---------------------------------------------------------------------------


def test_create_install_plan_vnish_amlogic_restore_verified_picks_vnish_rootfs_window_route(
    monkeypatch, tmp_path
):
    """All four gates green → planner commits AMLOGIC_ROOTFS_WINDOW
    method and the matcher returns the new vnish route."""
    _patch_ssh_for(
        monkeypatch,
        lambda: _FakeRootVnishAmlogicSession(_vnish_amlogic_gather_output()),
    )
    artifact_dir = _restore_verified_vnish_amlogic_artifacts(tmp_path)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.140"),
            _am3_s19j_vnish_package(),
            artifact_dir=str(artifact_dir),
            accept_vnish_aml_rootfs_window=True,
            accept_unsigned_package_lab_only=True,
            accept_risk=True,
        )
    )

    assert plan.risk_warning is not None and plan.risk_warning.acknowledged
    assert plan.source_firmware == "vnish"
    assert plan.board_family == "amlogic"
    # VNish-on-Amlogic preserves Bitmain's canonical 7-partition NAND
    # layout, so detect_board_target returns "amlogic-stock". The route
    # is discriminated from the stock routes by source_firmware="vnish"
    # + product_family="s19j" + the VnishCgminer capability gate.
    assert plan.board_target == "amlogic-stock"
    assert plan.artifact_state == "restore_verified"
    assert plan.method == installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW
    assert plan.planner_outcome == "supported"
    assert plan.route_id == "amlogic-vnish-rootfs_window_lab"
    assert plan.missing_capabilities == []
    assert "root-ssh" in plan.available_capabilities
    assert "restore-verified" in plan.available_capabilities
    assert "vnish-cgminer-detected" in plan.available_capabilities
    assert plan.vnish_aml_rootfs_window_accepted is True
    # The CLI proof-scope surface treats this exactly like the stock
    # rootfs-window routes.
    assert install_command._proof_scope_for_plan(plan) == "exact_target_lab_only"


def test_vnish_amlogic_all_gates_without_risk_ack_stops_on_acknowledgement(
    monkeypatch, tmp_path
):
    """Every route gate green but no ``--accept-risk``: the plan names the
    VNish route and stops on the single tier acknowledgement blocker."""
    _patch_ssh_for(
        monkeypatch,
        lambda: _FakeRootVnishAmlogicSession(_vnish_amlogic_gather_output()),
    )
    artifact_dir = _restore_verified_vnish_amlogic_artifacts(tmp_path)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.140"),
            _am3_s19j_vnish_package(),
            artifact_dir=str(artifact_dir),
            accept_vnish_aml_rootfs_window=True,
            accept_unsigned_package_lab_only=True,
        )
    )

    assert plan.route_id == "amlogic-vnish-rootfs_window_lab"
    assert plan.planner_outcome == "blocked"
    assert len(plan.blockers) == 1
    assert plan.blockers[0].startswith("Risk acknowledgement required")
    assert "--accept-risk" in plan.blockers[0]
    assert plan.to_dict()["risk_acknowledged"] is False


# ---------------------------------------------------------------------------
# C. Gate-by-gate: each gate is load-bearing
# ---------------------------------------------------------------------------


def test_vnish_amlogic_without_accept_flag_falls_back_to_evidence_gap(monkeypatch, tmp_path):
    """Missing ``--accept-vnish-aml-rootfs-window`` → evidence-gap, NOT
    a silent rootfs-window flash."""
    _patch_ssh_for(
        monkeypatch,
        lambda: _FakeRootVnishAmlogicSession(_vnish_amlogic_gather_output()),
    )
    artifact_dir = _restore_verified_vnish_amlogic_artifacts(tmp_path)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.140"),
            _am3_s19j_vnish_package(),
            artifact_dir=str(artifact_dir),
            # accept flag omitted — default False
        )
    )

    assert plan.method is None
    assert plan.planner_outcome == "evidence-gap"
    assert plan.route_id == "vnish-amlogic-stock-evidence-gap"


def test_vnish_amlogic_without_cgminer_marker_falls_back_to_evidence_gap(
    monkeypatch, tmp_path
):
    """Missing ``/usr/bin/cgminer`` marker on the live miner →
    VnishCgminer state NOT detected → evidence-gap even with flag."""
    _patch_ssh_for(
        monkeypatch,
        lambda: _FakeRootVnishAmlogicSession(
            _vnish_amlogic_gather_output(cgminer=False)
        ),
    )
    artifact_dir = _restore_verified_vnish_amlogic_artifacts(tmp_path)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.140"),
            _am3_s19j_vnish_package(),
            artifact_dir=str(artifact_dir),
            accept_vnish_aml_rootfs_window=True,
        )
    )

    assert "vnish-cgminer-detected" not in plan.available_capabilities
    assert plan.method is None
    assert plan.planner_outcome == "evidence-gap"
    assert plan.route_id == "vnish-amlogic-stock-evidence-gap"


def test_vnish_amlogic_without_s11board_marker_falls_back_to_evidence_gap(
    monkeypatch, tmp_path
):
    """Missing ``/etc/init.d/S11board`` marker → VnishCgminer state
    NOT detected (W15.D both-markers contract)."""
    _patch_ssh_for(
        monkeypatch,
        lambda: _FakeRootVnishAmlogicSession(
            _vnish_amlogic_gather_output(s11board=False)
        ),
    )
    artifact_dir = _restore_verified_vnish_amlogic_artifacts(tmp_path)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.140"),
            _am3_s19j_vnish_package(),
            artifact_dir=str(artifact_dir),
            accept_vnish_aml_rootfs_window=True,
        )
    )

    assert "vnish-cgminer-detected" not in plan.available_capabilities
    assert plan.method is None
    assert plan.planner_outcome == "evidence-gap"


def test_vnish_amlogic_non_root_ssh_falls_back_to_evidence_gap(monkeypatch, tmp_path):
    """Non-root SSH session → no ``root-ssh`` capability → evidence-gap
    even with flag + VnishCgminer state detected."""
    _patch_ssh_for(
        monkeypatch,
        lambda: _FakeNonRootVnishAmlogicSession(_vnish_amlogic_gather_output()),
    )
    artifact_dir = _restore_verified_vnish_amlogic_artifacts(tmp_path)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.140"),
            _am3_s19j_vnish_package(),
            artifact_dir=str(artifact_dir),
            accept_vnish_aml_rootfs_window=True,
        )
    )

    assert "root-ssh" not in plan.available_capabilities
    assert plan.method is None
    assert plan.planner_outcome == "evidence-gap"


def test_vnish_amlogic_without_restore_verified_falls_back_to_evidence_gap(
    monkeypatch, tmp_path
):
    """No --artifact-dir → artifact_state stays empty → evidence-gap."""
    _patch_ssh_for(
        monkeypatch,
        lambda: _FakeRootVnishAmlogicSession(_vnish_amlogic_gather_output()),
    )

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.140"),
            _am3_s19j_vnish_package(),
            # No artifact_dir
            accept_vnish_aml_rootfs_window=True,
        )
    )

    assert plan.artifact_state != "restore_verified"
    assert plan.method is None
    assert plan.planner_outcome == "evidence-gap"


# ---------------------------------------------------------------------------
# D. Executor route-validator + downstream behavior
# ---------------------------------------------------------------------------


def _vnish_route_plan(*, with_flag: bool = True, caps: list[str] | None = None) -> installer.InstallPlan:
    """Build a minimally-valid plan for the vnish rootfs-window route.

    Defaults match the happy-path: source=vnish, board=amlogic, target=
    amlogic-stock (VNish preserves the stock 7-partition layout),
    route_id matches, all 4 gates green. Caller can flip individual
    gates for each negative test.
    """
    plan = installer.InstallPlan(miner=Miner(ip="x"), method=None, source_firmware="vnish")
    plan.board_family = "amlogic"
    plan.board_target = "amlogic-stock"
    plan.planner_outcome = "supported"
    plan.route_id = "amlogic-vnish-rootfs_window_lab"
    plan.available_capabilities = caps if caps is not None else [
        "auth-ssh",
        "root-ssh",
        "vnish-cgminer-detected",
        "persistent-install",
    ]
    plan.vnish_aml_rootfs_window_accepted = with_flag
    return plan


def test_validate_amlogic_rootfs_window_route_accepts_vnish_route_with_gates():
    """Direct unit test of the executor's route validator: vnish route
    passes when source/board/caps/flag are all set."""
    plan = _vnish_route_plan()
    package = _am3_s19j_vnish_package()
    assert installer._validate_amlogic_rootfs_window_route(plan, package) is None


def test_validate_amlogic_rootfs_window_route_rejects_vnish_route_without_flag():
    """Executor refuses the vnish route when the flag isn't set even if
    the route_id matches (defense-in-depth — planner shouldn't get
    here, but the executor still gates)."""
    plan = _vnish_route_plan(
        with_flag=False,
        caps=["auth-ssh", "root-ssh", "vnish-cgminer-detected"],
    )
    err = installer._validate_amlogic_rootfs_window_route(plan, _am3_s19j_vnish_package())
    assert err is not None
    assert "--accept-vnish-aml-rootfs-window" in err


def test_validate_amlogic_rootfs_window_route_rejects_vnish_route_without_cgminer_state():
    """Executor refuses the vnish route when VnishCgminer wasn't
    detected (defense-in-depth)."""
    plan = _vnish_route_plan(caps=["auth-ssh", "root-ssh"])
    err = installer._validate_amlogic_rootfs_window_route(plan, _am3_s19j_vnish_package())
    assert err is not None
    assert "VnishCgminer" in err


def test_validate_amlogic_rootfs_window_route_rejects_vnish_route_with_wrong_source_firmware():
    """Executor refuses if route_id is vnish but source_firmware is
    stock — pinning a route never bypasses source-firmware gating."""
    plan = _vnish_route_plan()
    plan.source_firmware = "stock"
    err = installer._validate_amlogic_rootfs_window_route(plan, _am3_s19j_vnish_package())
    assert err is not None
    assert "vnish source firmware" in err


def test_validate_amlogic_rootfs_window_route_rejects_vnish_route_with_wrong_target():
    """Executor refuses if route_id is vnish but board_target is
    NOT `amlogic-stock` (e.g. someone pinned the route on an
    `amlogic-s21` unit). VNish-on-Amlogic must detect as `amlogic-stock`
    via the canonical 7-partition layout."""
    plan = _vnish_route_plan()
    plan.board_target = "amlogic-s21"
    err = installer._validate_amlogic_rootfs_window_route(plan, _am3_s19j_vnish_package())
    assert err is not None
    assert "amlogic-stock" in err


# ---------------------------------------------------------------------------
# E. Stock-Amlogic routes unchanged (regression guard)
# ---------------------------------------------------------------------------


def test_validate_amlogic_rootfs_window_route_still_accepts_legacy_stock_route():
    """The stock-Amlogic rootfs-window route still validates cleanly —
    Phase v2-2A must not regress the existing routes."""
    plan = installer.InstallPlan(miner=Miner(ip="x"), method=None, source_firmware="stock")
    plan.board_family = "amlogic"
    plan.board_target = "amlogic-stock"
    plan.planner_outcome = "supported"
    plan.route_id = "stock-amlogic-stock-rootfs_window_lab"
    plan.available_capabilities = ["auth-ssh", "root-ssh"]

    package = InstallPackage(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        manifest=PackageManifest(
            package_type="sysupgrade",
            board_family="am3",
            board_target="amlogic-stock",
            target_side_sysupgrade=False,
            toolbox_install_mode="host_driven_rootfs_window_lab",
            toolbox_target_side_sysupgrade=False,
        ),
        manifest_bytes=b"{}",
    )
    assert installer._validate_amlogic_rootfs_window_route(plan, package) is None


def test_validate_amlogic_rootfs_window_route_still_accepts_s19jpro_stock_route():
    """No regression on the Wave 2B S19j Pro stock-Amlogic route."""
    plan = installer.InstallPlan(miner=Miner(ip="x"), method=None, source_firmware="stock")
    plan.board_family = "amlogic"
    plan.board_target = "amlogic-stock"
    plan.planner_outcome = "supported"
    plan.route_id = "amlogic-s19jpro-stock-rootfs_window_lab"
    plan.available_capabilities = ["auth-ssh", "root-ssh"]

    package = InstallPackage(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        manifest=PackageManifest(
            package_type="sysupgrade",
            board_family="am3",
            board_target="am3-s19j",
            target_side_sysupgrade=False,
            toolbox_install_mode="host_driven_rootfs_window_lab",
            toolbox_target_side_sysupgrade=False,
        ),
        manifest_bytes=b"{}",
    )
    assert installer._validate_amlogic_rootfs_window_route(plan, package) is None


# ---------------------------------------------------------------------------
# F. CLI wiring
# ---------------------------------------------------------------------------


def _build_install_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    install_command.register(subparsers)
    return parser


def test_cli_install_exposes_accept_vnish_aml_rootfs_window_flag():
    """The new operator flag is wired into the CLI argparse surface."""
    parser = _build_install_parser()
    args = parser.parse_args(
        [
            "install",
            "203.0.113.140",
            "--accept-vnish-aml-rootfs-window",
        ]
    )
    assert getattr(args, "accept_vnish_aml_rootfs_window", False) is True


def test_cli_install_accept_vnish_aml_flag_defaults_false():
    """Default for the flag is False (no silent rootfs-window flash)."""
    parser = _build_install_parser()
    args = parser.parse_args(["install", "203.0.113.140"])
    assert getattr(args, "accept_vnish_aml_rootfs_window", False) is False


def test_create_install_plan_accepts_accept_vnish_aml_rootfs_window_kwarg():
    """Regression guard: the kwarg name stays stable so the CLI
    plumbing (and any external callers) keep working."""
    sig_kwargs = installer.create_install_plan.__code__.co_varnames
    assert "accept_vnish_aml_rootfs_window" in sig_kwargs
