# SPDX-License-Identifier: GPL-3.0-only
"""Real session-file resume controls; target receipt states are a desk fixture."""
from __future__ import annotations

import json
from pathlib import Path
import shlex

import pytest

from dcent_toolbox.core import am2_stock8_executor as ex
from dcent_toolbox.core.am2_first_install_executor import _recovery_client_key


MUTATIONS = (
    (False, "install", "kernel_committed"),
    (False, "restore-kernel", "stock_kernel_restored"),
    (True, "install", "committed"),
    (True, "restore-stock-kernel", "stock_boot_window_restored"),
)
WRONG_TERMINALS = tuple(
    (recovery, action, wrong)
    for recovery, action, expected in MUTATIONS
    for _, _, wrong in MUTATIONS
    if wrong != expected
)
INCOMPLETE = tuple(
    (recovery, action, expected, state)
    for recovery, action, expected in MUTATIONS
    for state in (("env_commit_pending", "writing") if recovery else
                  ("kernel_commit_pending", "preflight_ready"))
)


class FileReceiptTransport:
    """Ordinary-file host protocol fixture: no shell, network or NAND operation."""

    target_host = "192.0.2.10"

    def __init__(self, root, phase, script, anchor):
        self.root = root
        self.phase = phase
        self.script = script
        self.anchor = anchor
        self.opens = 0
        self.closed = False
        self.calls = []

    def location(self, remote):
        relative = Path(remote.removeprefix("/"))
        assert remote.startswith("/") and not relative.is_absolute()
        assert ".." not in relative.parts
        return self.root / relative

    def store(self, remote, raw):
        path = self.location(remote)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def respond(self, state, code=0):
        self.store("/fixture/state", (state + "\n").encode())
        self.store("/fixture/exit", (str(code) + "\n").encode())

    def open(self):
        self.opens += 1
        self.closed = False

    def close(self):
        self.closed = True

    def read_file(self, path, limit=1048576):
        raw = self.location(path).read_bytes()
        assert len(raw) <= limit
        return raw

    def run(self, command, timeout=600):
        args = shlex.split(command)
        assert args[0] == "sh" and args[1] == self.script
        assert args[2] in {"install", "restore-kernel", "restore-stock-kernel", "status"}
        if self.phase == "stage1":
            assert len(args) == 5 and args[4] == self.anchor
        else:
            assert len(args) == 3
        self.calls.append(command)
        state = self.read_file("/fixture/state").decode().strip()
        code = int(self.read_file("/fixture/exit"))
        raw = (f"schema=dcentos.am2-stock8-{self.phase}-receipt.v1\n"
               f"request_sha256={self.anchor}\nstate={state}\nreboot_performed=false\n").encode()
        self.store("/fixture/last-receipt", raw)
        self.store("/fixture/commands.json", json.dumps(self.calls).encode())
        return code, self.read_file("/fixture/last-receipt").decode()


@pytest.fixture
def resume_case(tmp_path):
    def create(recovery):
        directory = "/tmp/dcent-am2-stock8-" + "a" * 32
        phase = "stage2" if recovery else "stage1"
        script = "/usr/sbin/dcent-stock-stage2" if recovery else directory + "/stage1.sh"
        request_path = "/tmp/dcent-stock-recovery/inputs/request" if recovery else directory + "/request"
        stage1 = ex.STAGE1_PATH.read_bytes()
        stage2 = (Path(__file__).resolve().parents[2] / "dcentos/scripts/first_install/am2_stock_stage2.sh").read_bytes()
        request = (f"schema=dcentos.am2-stock8-{phase}-request.v1\nfixture=host-receipt-only\n").encode()
        anchor = ex._sha(request)
        target = FileReceiptTransport(tmp_path / "target-files", phase, script, anchor)
        target.store("/sys/class/net/eth0/address", b"02:00:00:00:00:01\n")
        target.store("/proc/mtd", ex.PROC_MTD)
        target.store(script, stage2 if recovery else stage1)
        target.store(request_path, request)
        session = tmp_path / "session.json"
        record = {"schema": ex.SESSION_SCHEMA, "target_host": target.target_host,
                  "recovery_target_host": target.target_host, "remote_directory": directory,
                  "mac": "02:00:00:00:00:01", "state": "retained_fixture",
                  "request_sha256": anchor, "migration_request_sha256": anchor,
                  "stage1_sha256": ex._sha(stage1), "stage2_sha256": ex._sha(stage2)}
        if recovery:
            # Use the existing real protected-key writer and later real key reader;
            # this ephemeral test credential authorizes no target or release.
            key, public = _recovery_client_key(session)
            record.update(recovery_client_key_path=str(key), recovery_client_public_sha256=ex._sha(public))
        ex._atomic_json(session, record, new=True)
        return session, target
    return create


def retained(session, target, state, code):
    record = json.loads(session.read_bytes())
    assert record["state"] == state and record["exit_code"] == code
    assert record["phase"] == target.phase
    assert record["receipt"] == {"schema": f"dcentos.am2-stock8-{target.phase}-receipt.v1",
                                  "request_sha256": target.anchor, "state": state,
                                  "reboot_performed": "false"}
    assert record["output_tail"] == target.read_file("/fixture/last-receipt").decode()
    assert target.closed
    return record


@pytest.mark.parametrize("recovery,action,expected", MUTATIONS)
def test_each_resume_mutation_accepts_its_exact_success(resume_case, recovery, action, expected):
    session, target = resume_case(recovery)
    target.respond(expected)
    result = ex.resume_am2_stock8_first_install(session, target, recovery_boot=recovery,
                                               action=action, confirm=True)
    assert result == retained(session, target, expected, 0)
    assert len(target.calls) == 1


@pytest.mark.parametrize("recovery,action,wrong", WRONG_TERMINALS)
def test_other_phase_or_action_success_is_not_this_success(resume_case, recovery, action, wrong):
    session, target = resume_case(recovery)
    target.respond(wrong)
    with pytest.raises(ex.Am2FirstInstallError, match="did not complete"):
        ex.resume_am2_stock8_first_install(session, target, recovery_boot=recovery,
                                           action=action, confirm=True)
    retained(session, target, wrong, 0)
    assert len(target.calls) == 1


@pytest.mark.parametrize("recovery,action,expected,state", INCOMPLETE)
def test_incomplete_zero_exit_is_retained_and_retry_rechecks_authority(resume_case, recovery, action, expected, state):
    session, target = resume_case(recovery)
    target.respond(state)
    with pytest.raises(ex.Am2FirstInstallError, match="did not complete"):
        ex.resume_am2_stock8_first_install(session, target, recovery_boot=recovery,
                                           action=action, confirm=True)
    retained(session, target, state, 0)
    before = session.read_bytes()
    session.with_name("incomplete-before-retry.json").write_bytes(before)
    with pytest.raises(ex.Am2FirstInstallError, match="confirmation"):
        ex.resume_am2_stock8_first_install(session, target, recovery_boot=recovery, action=action)
    assert target.opens == 1 and len(target.calls) == 1 and session.read_bytes() == before
    target.store("/sys/class/net/eth0/address", b"02:00:00:00:00:02\n")
    with pytest.raises(ex.Am2FirstInstallError, match="unit identity"):
        ex.resume_am2_stock8_first_install(session, target, recovery_boot=recovery,
                                           action=action, confirm=True)
    assert target.opens == 2 and len(target.calls) == 1 and target.closed
    assert session.read_bytes() == before
    target.store("/sys/class/net/eth0/address", b"02:00:00:00:00:01\n")
    target.respond(expected)
    result = ex.resume_am2_stock8_first_install(session, target, recovery_boot=recovery,
                                               action=action, confirm=True)
    assert result == retained(session, target, expected, 0)
    assert target.opens == 3 and len(target.calls) == 2


@pytest.mark.parametrize("recovery,state", (
    (False, "preflight"), (False, "kernel_commit_pending"), (False, "stock_kernel_restored"),
    (True, "ready"), (True, "env_commit_pending"), (True, "stock_boot_window_restored"),
))
def test_status_reports_incomplete_or_restored_state_without_confirmation(resume_case, recovery, state):
    session, target = resume_case(recovery)
    target.respond(state)
    result = ex.resume_am2_stock8_first_install(session, target, recovery_boot=recovery, action="status")
    assert result == retained(session, target, state, 0)
    assert shlex.split(target.calls[0])[2] == "status"


@pytest.mark.parametrize("recovery,action,expected", MUTATIONS)
def test_nonzero_exit_cannot_borrow_expected_terminal_state(resume_case, recovery, action, expected):
    session, target = resume_case(recovery)
    target.respond(expected, code=1)
    with pytest.raises(ex.Am2FirstInstallError, match="incomplete"):
        ex.resume_am2_stock8_first_install(session, target, recovery_boot=recovery,
                                           action=action, confirm=True)
    retained(session, target, expected, 1)
    assert len(target.calls) == 1
