"""Execute the actual POSIX launch block with real process-group HUP.

Admission/topology is separately executed without adapters in held carrier
QEMU. These native tests start at the admitted launch boundary because this
host does not have the carrier mount topology. Root-owned custody itself
runs without adapters, including the global receipt and child claim. All child processes
and ordinary files belong to uniquely created private test transactions.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import signal
import subprocess
import time

import pytest

from dcent_toolbox.core.s9_carrier_staging import CarrierWorkspace, render_child_admission
from tests.test_s9_carrier_custody import custody, prepare, launch  # shared explicit native admission adapter
from dcent_toolbox.core.stage1_builder import build_stage1, InstallMethod


SHELLS = [["/bin/sh"]] + ([[shutil.which("busybox"), "ash"]] if shutil.which("busybox") else [])


@pytest.fixture
def workspace(request):
    request.getfixturevalue("custody")
    if getattr(os, "getuid", lambda: 1)() != 0:
        pytest.skip("custody metadata requires root")
    return prepare(["/bin/sh"])


def wait_file(path, process=None):
    deadline = time.monotonic() + 5
    while not path.exists() and time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            break
        time.sleep(.01)
    assert path.exists(), "child did not reach the required custody point"


@pytest.mark.parametrize("shell", SHELLS)
def test_disconnect_group_hup_preserves_child_and_log_after_payload_cleanup(workspace, shell):
    evidence = Path(workspace.evidence)
    script = Path(workspace.payload) / "stage1.sh"
    script.write_text("set -eu\n" + render_child_admission(workspace) + f'''
printf '%s\n' "$$" > '{evidence}/child'
printf 'READBACK_READY\n'
while [ ! -e '{evidence}/release' ]; do sleep .01; done
carrier_arm_nand
carrier_release_success
rm -rf '{workspace.payload}'
printf 'READBACK_COMPLETE\n'
touch '{evidence}/done'
''')
    child_pid = None
    with (evidence / "launcher.log").open("w") as log:
        parent = subprocess.Popen(shell + ["-c", launch(shell, workspace)], stdin=subprocess.DEVNULL,
                                  stdout=log, stderr=log, start_new_session=True)
        try:
            wait_file(evidence / "child", parent)
            child_pid = int((evidence / "child").read_text())
            os.killpg(parent.pid, signal.SIGHUP)  # Both SSH launcher and its child receive HUP.
            parent.wait(timeout=5)
            assert parent.returncode != 0
            os.kill(child_pid, 0)
            (evidence / "release").touch()
            wait_file(evidence / "done")
            assert not Path(workspace.payload).exists()
            assert Path(workspace.log).read_text() == "READBACK_READY\nREADBACK_COMPLETE\n"
        finally:
            if parent.poll() is None:
                os.killpg(parent.pid, signal.SIGTERM)
                parent.wait(timeout=5)
            if child_pid is not None and not (evidence / "done").exists():
                try:
                    if os.getpgid(child_pid) == parent.pid:
                        os.killpg(parent.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass


@pytest.mark.parametrize("shell", SHELLS)
def test_child_failure_is_retained_for_host_even_when_log_cat_succeeds(workspace, shell):
    (Path(workspace.payload) / "stage1.sh").write_text("set -eu\n" + render_child_admission(workspace) + "printf 'FAILED_BEFORE_COMMIT\\n'\nexit 7\n")
    result = subprocess.run(shell + ["-c", launch(shell, workspace)], stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=5)
    assert "DCENT_EXIT=7\n" in result.stdout
    assert "FAILED_BEFORE_COMMIT\n" in result.stdout
    assert Path(workspace.log).read_text() == "FAILED_BEFORE_COMMIT\n"


def test_phase2_requires_typed_custody_before_payload_or_nand_can_be_authored():
    with pytest.raises(ValueError, match="admitted private RAM"):
        build_stage1(InstallMethod.STOCK_PHASE2, "a" * 64, has_uboot_env=True, env_source={"test": "source"}, env_updates={"test": "final"})


def test_phase1_keeps_its_own_stock_staging_and_rejects_carrier_profile(workspace):
    script = build_stage1(InstallMethod.STOCK_PHASE1, "a" * 64)
    assert 'STAGING="/data/dcent_install"' in script
    with pytest.raises(ValueError, match="only to S9 stock phase2"):
        build_stage1(InstallMethod.STOCK_PHASE1, "a" * 64, carrier_workspace=workspace)
