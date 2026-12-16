"""Real root filesystem/process tests of the authored carrier custody protocol.

Only carrier mount/capacity admission is adapted here; it is independently
executed in the held-kernel guest. All receipt metadata, inode identities,
atomic claims, kernel boot/PID identities and actual shells run unchanged.
No device is opened and no command performs a NAND operation.
"""
from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import secrets
import shlex
import shutil
import signal
import subprocess
import tempfile
import time

import pytest

from dcent_toolbox.core import s9_carrier_staging as staging


SHELLS = [["/bin/sh"]] + ([[shutil.which("busybox"), "ash"]] if shutil.which("busybox") else [])
pytestmark = pytest.mark.skipif(getattr(os, "getuid", lambda: 1)() != 0, reason="custody metadata requires root")


@pytest.fixture
def custody(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="dcent-s9-custody-", dir="/tmp") as raw_root:
        root = Path(raw_root)
        monkeypatch.setattr(staging, "_PREFIX", str(root / "install."))
        monkeypatch.setattr(staging, "LOCK_PATH", str(root / "global.lock"))
        monkeypatch.setattr(staging, "_TOPOLOGY", '''
carrier_error() { echo "DCENT_CARRIER_ERROR:$1" >&2; exit 1; }
carrier_capacity() { :; }
''')
        yield root


def run(shell, text):
    return subprocess.run(shell + ["-c", text], capture_output=True, text=True, timeout=5)


def launch(shell, workspace):
    # Native /bin/sh is dash. Map only the carrier's sh executable to the
    # selected actual interpreter, retaining the authored launch protocol.
    command = " ".join(shlex.quote(arg) for arg in shell)
    return staging.render_launch(workspace).replace("exec sh '", "exec " + command + " '")


def prepare(shell):
    nonce = secrets.token_hex(16)
    result = run(shell, staging.render_preparation(nonce, 1))
    assert result.returncode == 0, result.stderr
    return staging.parse_prepared(result.stdout, nonce)


def wait_file(path, process=None):
    deadline = time.monotonic() + 5
    while not path.exists() and time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            break
        time.sleep(.01)
    assert path.exists(), f"did not reach custody point {path}"


def assert_second_refused(shell):
    result = run(shell, staging.render_preparation(secrets.token_hex(16), 1))
    assert result.returncode != 0
    assert "phase2 custody already exists" in result.stderr


@pytest.mark.parametrize("shell", SHELLS)
def test_clean_unstarted_abort_allows_another_transaction(custody, shell):
    w = prepare(shell)
    assert run(shell, staging.render_abort_staging(w)).returncode == 0
    assert not Path(staging.LOCK_PATH).exists()
    assert Path(w.evidence).is_dir()  # Evidence is never removed by lock cleanup.
    prepare(shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_readonly_resume_probe_refuses_existing_epoch_before_env_read(custody, shell):
    w = prepare(shell)
    called = custody / "observed-env"
    stub = f"fw_printenv() {{ touch '{called}'; printf 'TEST_ONLY_source=value\\n'; }}\n"
    result = run(shell, stub + staging.render_source_probe())
    assert result.returncode != 0 and "custody already exists" in result.stderr
    assert not called.exists()
    assert run(shell, staging.render_abort_staging(w)).returncode == 0
    result = run(shell, stub + staging.render_source_probe())
    assert result.returncode == 0 and called.exists()


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("point", ["armed-before-claim", "claimed", "nand-armed"])
def test_parent_kill_cannot_reclaim_live_or_unclaimed_armed_child(custody, shell, point):
    w = prepare(shell)
    evidence = Path(w.evidence)
    child = f"printf '%s\\n' \"$$\" > '{evidence}/pid'\n"
    if point == "armed-before-claim":
        child += f"touch '{evidence}/point'\nwhile [ ! -e '{evidence}/go' ]; do sleep .01; done\n"
    child += staging.render_child_admission(w)
    if point == "nand-armed":
        child += "carrier_arm_nand\n"
    if point != "armed-before-claim":
        child += f"touch '{evidence}/point'\nwhile [ ! -e '{evidence}/go' ]; do sleep .01; done\n"
    child += f"touch '{evidence}/done'\nexit 9\n"
    Path(w.payload, "stage1.sh").write_text("set -eu\n" + child)
    with (evidence / "launcher.log").open("w") as log:
        parent = subprocess.Popen(shell + ["-c", launch(shell, w)], stdin=subprocess.DEVNULL,
                                  stdout=log, stderr=log, start_new_session=True)
        try:
            wait_file(evidence / "point", parent)
            pid = int((evidence / "pid").read_text())
            parent.kill()  # SSH parent dies while its exact mutation child survives.
            parent.wait(timeout=5)
            os.kill(pid, 0)
            assert_second_refused(shell)
            assert run(shell, staging.render_abort_staging(w)).returncode != 0
            assert run(shell, staging.render_abort_staging(w, refused_child=True)).returncode != 0
            (evidence / "go").touch()
            wait_file(evidence / "done")
            deadline = time.monotonic() + 3
            wanted = "nand-armed" if point == "nand-armed" else "refused-prewrite"
            while f"phase={wanted}\n" not in Path(staging.LOCK_PATH, "owner").read_text() and time.monotonic() < deadline:
                time.sleep(.01)
            assert f"phase={wanted}\n" in Path(staging.LOCK_PATH, "owner").read_text()
            assert_second_refused(shell)
        finally:
            if parent.poll() is None:
                parent.kill()
                parent.wait(timeout=5)
            try:
                os.killpg(parent.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass


@pytest.mark.parametrize("shell", SHELLS)
def test_prewrite_refusal_can_release_only_after_exact_child_exit(custody, shell):
    w = prepare(shell)
    script = staging.render_child_admission(w) + "exit 7\n"
    Path(w.payload, "stage1.sh").write_text("set -eu\n" + script)
    result = run(shell, launch(shell, w))
    assert "DCENT_EXIT=7\n" in result.stdout
    assert "phase=refused-prewrite\n" in Path(staging.LOCK_PATH, "owner").read_text()
    assert run(shell, staging.render_abort_staging(w, refused_child=True)).returncode == 0
    assert not Path(staging.LOCK_PATH).exists()
    prepare(shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_success_release_is_bound_to_exact_claimed_child_and_nand_epoch(custody, shell):
    w = prepare(shell)
    child = staging.render_child_admission(w) + "carrier_arm_nand\ncarrier_release_success\nprintf 'VERIFIED\\n'\n"
    Path(w.payload, "stage1.sh").write_text("set -eu\n" + child)
    result = run(shell, launch(shell, w))
    assert "DCENT_EXIT=0\n" in result.stdout, result.stdout + result.stderr
    assert not Path(staging.LOCK_PATH).exists()
    assert Path(w.log).read_text() == "VERIFIED\n"
    prepare(shell)


@pytest.mark.parametrize("shell", SHELLS)
def test_boot_change_and_replaced_lock_inode_refuse_before_claim(custody, shell):
    w = prepare(shell)
    wrong_boot = replace(w, boot_id="00000000-0000-0000-0000-000000000000")
    assert run(shell, staging.render_guard(wrong_boot)).returncode != 0
    old = Path(staging.LOCK_PATH)
    old.rename(custody / "original.lock")
    old.mkdir(mode=0o700)
    shutil.copyfile(custody / "original.lock/owner", old / "owner")
    (old / "owner").chmod(0o600)
    assert run(shell, staging.render_guard(w)).returncode != 0
    assert not (old / "child").exists()


@pytest.mark.parametrize("shell", SHELLS)
def test_duplicate_child_cannot_modify_first_claim_or_publish_refusal(custody, shell):
    w = prepare(shell)
    evidence = Path(w.evidence)
    child = staging.render_child_admission(w) + f"touch '{evidence}/point'\nwhile [ ! -e '{evidence}/go' ]; do sleep .01; done\n"
    Path(w.payload, "stage1.sh").write_text("set -eu\n" + child)
    parent = subprocess.Popen(shell + ["-c", launch(shell, w)], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        wait_file(evidence / "point", parent)
        before = Path(staging.LOCK_PATH, "child/owner").read_bytes()
        result = run(shell, "set -eu\n" + staging.render_child_admission(w))
        assert result.returncode != 0
        assert "already claimed" in result.stderr
        assert Path(staging.LOCK_PATH, "child/owner").read_bytes() == before
        assert "phase=armed\n" in Path(staging.LOCK_PATH, "owner").read_text()
    finally:
        (evidence / "go").touch()
        parent.wait(timeout=5)


@pytest.mark.parametrize("shell", SHELLS)
def test_parent_dies_after_arm_before_fork_no_unknown_reclaim(custody, shell):
    w = prepare(shell)
    evidence = Path(w.evidence)
    # Stop exactly between durable arm publication and the production fork.
    before_fork = staging.render_launch(w).split("(trap '' HUP; exec sh", 1)[0]
    parent = subprocess.Popen(shell + ["-c", before_fork +
                              f"touch '{evidence}/armed'\nwhile :; do sleep 1; done\n"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              start_new_session=True)
    try:
        wait_file(evidence / "armed", parent)
        assert not Path(staging.LOCK_PATH, "child").exists()
        parent.kill()
        parent.wait(timeout=5)
        assert_second_refused(shell)
        assert run(shell, staging.render_abort_staging(w)).returncode != 0
        assert run(shell, staging.render_abort_staging(w, refused_child=True)).returncode != 0
        assert "phase=armed\n" in Path(staging.LOCK_PATH, "owner").read_text()
    finally:
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=5)
        try:
            os.killpg(parent.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass


@pytest.mark.parametrize("shell", SHELLS)
def test_success_release_before_nand_arm_is_refused(custody, shell):
    w = prepare(shell)
    Path(w.payload, "stage1.sh").write_text("set -eu\n" + staging.render_child_admission(w) +
                                           "carrier_release_success\n")
    result = run(shell, launch(shell, w))
    assert "DCENT_EXIT=1\n" in result.stdout
    assert Path(staging.LOCK_PATH).is_dir()
    assert "phase=refused-prewrite\n" in Path(staging.LOCK_PATH, "owner").read_text()
    assert_second_refused(shell)
