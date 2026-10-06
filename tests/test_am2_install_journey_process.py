# SPDX-License-Identifier: GPL-3.0-only
"""Full host journey through the real canonical POSIX transaction owner.

Requires the caller's outer heavy lock: the shared fixture compiles actual
production build identity and signs an XZ rootfs. NAND/UBI and reboot/procfs are
inert ordinary-file models, not a real board or kernel NAND rehearsal. Donor
FPGA/kernel byte fixtures remain explicitly scoped by the transaction fixture.
"""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import zlib

import pytest

from dcent_toolbox.core import am2_first_install_executor as ex
from dcent_toolbox.core import am2_install_journey as journey
from dcent_toolbox.core import signed_runtime_image as runtime
from dcent_toolbox.core.firstlight import tomllib
from tests.am2_runtime_fixture import am2_signed_rootfs
from tests.test_am2_first_install_executor import setup_install, ShellFixtureTransport, _put
from tests.test_am2_install_capture import Source
from tests.test_am2_install_journey import RunningImage

REAL_BACKUP_VALIDATOR = ex.validate_recovery_inputs


class JourneyTransport(ShellFixtureTransport):
    def initialize_source(self):
        source = Source()
        for name, value in source.files.items():
            _put(self.root, name.lstrip("/"), value)
        self.reboots = 0
        self.after_reboot = None
        self.reboot_disconnect = False
        for index, (_, size) in enumerate(ex.EXPECTED_PARTITIONS):
            path = self.root / f"dev/mtd{index}"
            path.parent.mkdir(exist_ok=True)
            with path.open("xb") as stream:
                stream.truncate(size)
        data = (self.root / "env").read_bytes().replace(b"\n", b"\0") + b"\0"
        data += b"\xff" * (131072 - 5 - len(data))
        record = struct.pack("<I", zlib.crc32(data)) + b"\1" + data
        (self.root / "dev/mtd4").write_bytes(record * 2 + b"\xff" * 262144)

    def download_file(self, device, destination, size):
        assert (self.root / device.lstrip("/")).stat().st_size == size
        with (self.root / device.lstrip("/")).open("rb") as source, destination.open("xb") as target:
            shutil.copyfileobj(source, target)

    def run(self, command, timeout=600):
        if command.startswith("if [ -e "):
            path = self.root / command.split()[3].lstrip("/")
            return 0, "present" if path.exists() or path.is_symlink() else ""
        if command.startswith("sha256sum "):
            name = command.split()[1]
            return 0, ex._file_sha(self.root / name.lstrip("/")) + "  " + name + "\n"
        if command == "sync && /sbin/reboot":
            assert b"dcent_native_slot=2\n" in (self.root / "env").read_bytes()
            self.reboots += 1
            # The boot model loads actual bytes written by canonical stage1,
            # including its migrated config, not an independent expected copy.
            files = runtime.squashfs_files((self.root / "flash/rootfs").read_bytes())
            config = (self.root / "flash/data/dcentrald.toml").read_bytes()
            boot = RunningImage(files, config)
            for name, value in boot.files.items():
                if name != "/proc/mtd":
                    _put(self.root, name.lstrip("/"), value)
            if self.after_reboot:
                self.after_reboot(self)
            if self.reboot_disconnect:
                raise EOFError("model SSH reboot disconnect")
            return 0, ""
        if command == "/usr/local/bin/dcentrald --check-firstlight-idle-config /data/dcentrald.toml":
            data = tomllib.loads((self.root / "data/dcentrald.toml").read_text(encoding="utf-8"))
            return (0 if data.get("mining", {}).get("enabled") is False else 1), ""
        return super().run(command, timeout)


@pytest.fixture
def prepared_journey(setup_install, monkeypatch):
    inputs, existing, session = setup_install
    # Unlike the leaf's repeated fault cases, this integration uses the actual
    # full-NAND validator over all captured partitions. No success substitute.
    monkeypatch.setattr(ex, "validate_recovery_inputs", REAL_BACKUP_VALIDATOR)
    existing.__class__ = JourneyTransport
    existing.initialize_source()
    options = dict(capsule=inputs.capsule, artifact_dir=inputs.artifact_dir,
        recovery_image=inputs.recovery_image, recovery_sha256=inputs.recovery_sha256,
        config=inputs.config, transport=existing, session_path=session, confirm=True)
    return options, existing


def test_full_capsule_capture_restore_source_stage1_reboot_and_signed_idle_join(prepared_journey):
    options, transport = prepared_journey
    transport.reboot_disconnect = True
    result = journey.execute_install_journey(**options)
    assert result["state"] == "installed_idle_verified"
    assert result["verification"]["asic_census"] == "not_performed"
    assert result["verification"]["physical_rails"] == "unmeasured"
    assert transport.mutations == ["install"] and transport.reboots == 1
    from dcent_toolbox.core.stock_revert_transaction import load_stock_restore_source
    source = load_stock_restore_source(Path(result["restore_source"]))
    assert source.unit["board_target"] == "am2-s19j" and set(source.images) == {7, 8}
    with pytest.raises(ValueError, match="completed"):
        journey.resume_install_journey(capsule=options["capsule"], config=options["config"],
            transport=transport, session_path=options["session_path"], confirm=True)
    assert transport.mutations == ["install"] and transport.reboots == 1


def test_actual_write_failure_cannot_reboot_or_claim_image_acceptance(prepared_journey):
    options, transport = prepared_journey
    transport.fail = "rootfs"
    with pytest.raises(ValueError):
        journey.execute_install_journey(**options)
    state = json.loads(options["session_path"].with_name(options["session_path"].name + ".journey.json").read_bytes())
    assert state["state"] == "interrupted" and state["interrupted_phase"] == "deployment_invoked"
    assert "verification" not in state and transport.reboots == 0
    assert b"firmware=1\n" in (transport.root / "env").read_bytes()
    # The original target owner, not the journey, must resolve incomplete writes.
    with pytest.raises(ValueError, match="not committed"):
        journey.resume_install_journey(capsule=options["capsule"], config=options["config"],
            transport=transport, session_path=options["session_path"], confirm=True)
    assert transport.mutations == ["install"] and transport.reboots == 0


def test_lost_final_verification_can_resume_without_second_flash_or_reboot(prepared_journey):
    options, transport = prepared_journey
    transport.after_reboot = lambda peer: _put(peer.root, "proc/123/exe", b"wrong actual process")
    with pytest.raises(ValueError, match="running daemon"):
        journey.execute_install_journey(**options)
    assert transport.mutations == ["install"] and transport.reboots == 1
    _put(transport.root, "proc/123/exe", (transport.root / runtime.DAEMON).read_bytes())
    result = journey.resume_install_journey(capsule=options["capsule"], config=options["config"],
        transport=transport, session_path=options["session_path"], confirm=True)
    assert result["state"] == "installed_idle_verified"
    assert transport.mutations == ["install"] and transport.reboots == 1


def test_explicit_commit_only_resume_checks_real_target_receipt(prepared_journey):
    options, transport = prepared_journey
    result = journey.execute_install_journey(**options, stop_after_commit=True)
    assert result["state"] == "committed_boot_pending" and transport.reboots == 0
    result = journey.resume_install_journey(capsule=options["capsule"], config=options["config"],
        transport=transport, session_path=options["session_path"], confirm=True)
    assert result["state"] == "installed_idle_verified"
    assert result["reboots"] == 1
    saved = json.loads(options["session_path"].with_name(options["session_path"].name + ".journey.json").read_bytes())
    assert saved["reboots"] == 1
    assert transport.mutations == ["install"] and transport.reboots == 1
