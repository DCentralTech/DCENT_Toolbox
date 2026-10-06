# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""AM1-A Drop-1 route scoping: the typed first-install-only contract.

Owner adjudication Option A (ratified 2026-09-15;
internal development notes):
an am1-s9 package whose rootfs exceeds the live-sysupgrade window
(17,743,872 B measured vs the 17,014,784 B = 134 LEB x 126,976 B window) may
still serve the FIRST-INSTALL route, but its MANIFEST must carry the typed
self-update denial: ``toolbox.install_mode=first_install_only`` with
``update_command`` null.

Pinned here (offline, no sockets):

* :data:`InstallPackage.self_update_denied` reports the typed denial from a
  real loaded tar (and stays False for legacy/dual-route manifests);
* the planner's already-DCENT_OS branch (the live-sysupgrade self-update
  route, also fanned out by the OTA rail) REFUSES such a package with the
  typed blocker — before any contact beyond the read-only gather.
"""
from __future__ import annotations

import asyncio

from dcent_toolbox.core import installer
from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core.miner import Miner

# Shared W15 planner fakes: the gather-output builder + fake SSH session the
# persistent-lab tests use to drive the REAL create_install_plan path.
from tests.test_install_w15_am2_persistent_lab import (  # noqa: E402
    _FakeSSHSession,
    _make_gather_output,
)
from tests.test_am1_s9_journey import signed_am1_package  # noqa: E402


def _load(tmp_path, monkeypatch, *, install_mode: str = "") -> InstallPackage:
    path = signed_am1_package(
        tmp_path, monkeypatch, name=f"fio-{install_mode or 'legacy'}",
        install_mode=install_mode,
    )
    return InstallPackage.load(path)


def test_self_update_denied_reports_the_typed_contract(tmp_path, monkeypatch):
    package = _load(tmp_path, monkeypatch, install_mode="first_install_only")
    assert package.manifest.toolbox_install_mode == "first_install_only"
    assert package.self_update_denied is True


def test_legacy_dual_route_manifest_is_not_denied(tmp_path, monkeypatch):
    package = _load(tmp_path, monkeypatch)
    assert package.manifest.toolbox_install_mode == ""
    assert package.self_update_denied is False
    dual = _load(tmp_path, monkeypatch, install_mode="target_sysupgrade")
    assert dual.manifest.toolbox_install_mode == "target_sysupgrade"
    assert dual.self_update_denied is False


def test_planner_refuses_first_install_only_on_self_update_route(
    monkeypatch, tmp_path
):
    """The already-DCENT_OS sysupgrade branch (the self-update route) must
    refuse a first-install-only package with the typed blocker instead of
    dispatching the over-window payload at the target."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    gather = _make_gather_output(
        firmware_type="dcentos",
        firmware_version="2026.09.15",
        # Daemon-down am1-s9 DCENT_OS unit: no bosminer model/HWID facts, so
        # identity comes from the on-disk /etc/dcentos/board_target.
        model="",
        hwid="",
        uio_count=14,
        active_slot="1",
        ubi_mtd_num="7",
        dcentos_disk_board_target="am1-s9",
        dcentos_disk_board_family="am1",
    )

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(gather)

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    package = _load(tmp_path, monkeypatch, install_mode="first_install_only")
    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="192.0.2.20"),
            package=package,
        )
    )
    assert any(
        "Package manifest denies the self-update route" in blocker
        for blocker in plan.blockers
    ), plan.blockers
    assert "first_install_only" in "\n".join(plan.blockers)

    # The dual-route shape on the same unit is NOT blocked by this gate
    # (its blockers, if any, come from the standing route machinery).
    dual = _load(tmp_path, monkeypatch, install_mode="target_sysupgrade")
    plan_dual = asyncio.run(
        installer.create_install_plan(
            Miner(ip="192.0.2.20"),
            package=dual,
        )
    )
    assert not any(
        "Package manifest denies the self-update route" in blocker
        for blocker in plan_dual.blockers
    ), plan_dual.blockers
