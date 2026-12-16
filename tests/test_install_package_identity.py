"""Plan/executor binding for the immutable selected install package."""

from __future__ import annotations

import asyncio

from dcent_toolbox.core import installer
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.stage1_builder import InstallMethod
from tests.authority_package_fixtures import make_signed_authority_package


def _supported_plan() -> installer.InstallPlan:
    return installer.InstallPlan(
        miner=Miner(ip="192.0.2.9"),
        method=InstallMethod.UBI_REPLACE,
        source_firmware="braiinsos",
        board_family="am1",
        board_target="am1-s9",
        planner_outcome="supported",
        route_id="braiinsos-am1-s9-ubi_replace",
    )


def test_plan_serializes_exact_validated_package_identity():
    package = make_signed_authority_package(
        rootfs=b"selected rootfs",
        board_target="am1-s9",
        board_family="am1",
        version="0.9.0",
    )
    plan = _supported_plan()

    installer._bind_install_package_identity(plan, package)

    assert plan.to_dict()["package"] == {
        "archive_sha256": package.source_archive_sha256,
        "version": "0.9.0",
        "rootfs_sha256": package.rootfs_sha256,
        "kernel_sha256": package.kernel_sha256,
        "fpga_sha256": "",
    }
    assert installer._install_package_identity_error(plan, package) == ""


def test_executor_refuses_package_changed_after_planning_before_target_session(
    monkeypatch,
):
    selected = make_signed_authority_package(
        rootfs=b"selected rootfs",
        board_target="am1-s9",
        board_family="am1",
        version="0.9.0",
    )
    substituted = make_signed_authority_package(
        rootfs=b"substituted rootfs",
        board_target="am1-s9",
        board_family="am1",
        version="0.9.0",
    )
    plan = _supported_plan()
    installer._bind_install_package_identity(plan, selected)

    async def unexpected_target_session(*args, **kwargs):
        raise AssertionError("package mismatch must refuse before target SSH")

    monkeypatch.setattr(installer, "_try_ssh_connect", unexpected_target_session)

    result = asyncio.run(
        installer.execute_install(
            plan.miner,
            plan,
            substituted,
        )
    )

    assert result.success is False
    assert result.error == (
        "Install package identity changed after planning: archive_sha256 mismatch."
    )
