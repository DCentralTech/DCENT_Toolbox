from __future__ import annotations

import asyncio

from dcent_toolbox.core import installer
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.installer import InstallMethod, InstallPlan, execute_install
from dcent_toolbox.core.miner import Miner


class _StagingSession:
    def __init__(self) -> None:
        self.commands: list[str] = []
        self.uploaded: list[tuple[bytes, str, int]] = []
        self.closed = False

    async def exec_command(self, cmd: str, timeout: float = 30.0):
        self.commands.append(cmd)
        if cmd == "mkdir -p /data":
            return 0, ""
        if cmd.startswith("df -Pk /data"):
            return 0, "58982\n"
        if cmd.startswith("touch /data/.dcent_stage_check"):
            return 0, "yes\n"
        if cmd == "mkdir -p /data/dcent_install":
            return 0, ""
        return 0, ""

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644) -> None:
        self.uploaded.append((data, remote_path, mode))

    async def exec_streaming(self, cmd: str, on_line=None, timeout: float = 30.0):
        self.commands.append(cmd)
        return 1, "DCENT_EXIT_CODE=1\nDCENT_ERROR:test stop before reboot\n"

    def close(self) -> None:
        self.closed = True


def test_execute_install_creates_missing_data_before_staging_checks(monkeypatch):
    session = _StagingSession()

    async def _connect(_ip: str, _password: str = ""):
        return session

    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)

    plan = InstallPlan(
        miner=Miner(ip="203.0.113.135"),
        method=InstallMethod.UBI_REPLACE,
        source_firmware="braiinsos",
        board_family="am1",
        board_target="am1-s9",
    )
    plan.planner_outcome = "supported"
    plan.available_capabilities = ["auth-ssh", "root-ssh", "persistent-install"]
    plan.needs_kernel = False
    plan.needs_uboot_env = False

    package = InstallPackage(
        rootfs=b"hsqs" + (b"\0" * 4096),
        manifest=PackageManifest(
            version="0.9.0",
            board_family="am1",
            board_target="am1-s9",
            package_type="sysupgrade",
        ),
    )

    result = asyncio.run(
        execute_install(
            Miner(ip="203.0.113.135"),
            plan,
            package,
            password="root",
        )
    )

    assert result.success is False
    assert session.commands.index("mkdir -p /data") < next(
        i for i, cmd in enumerate(session.commands) if cmd.startswith("df -Pk /data")
    )
    launch_cmd = next(cmd for cmd in session.commands if "stage1.sh" in cmd and "STAGE1_PID" in cmd)
    assert "command -v nohup" in launch_cmd
    assert "command -v setsid" in launch_cmd
    assert "trap '' HUP" in launch_cmd
    assert any(path == "/data/dcent_install/rootfs.squashfs" for _, path, _ in session.uploaded)
    assert any(path == "/data/dcent_install/stage1.sh" for _, path, _ in session.uploaded)
