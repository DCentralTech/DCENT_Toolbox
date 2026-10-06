# SPDX-License-Identifier: GPL-3.0-only
"""Host orchestration against a bounded target protocol simulator.

Actual owner enumeration/deadlines are Rust tests; actual S82/latch/stage and
restore paths are process tests. These cases exercise host refusal and cleanup,
not hardware acceptance or a substitute SafeOff authority.
"""
import hashlib
import json
import shlex

import pytest

from dcent_toolbox.core import firstlight_executor as ex
from dcent_toolbox.core.firstlight import FirstlightError
from tests.test_firstlight import ORIGINAL, reports, line


class Target:
    def __init__(self):
        self.opens = 0
        self.closed = False
        self.calls = []
        self.original = ORIGINAL
        self.phase = None
        self.session = None
        self.restore_refused = False
        self.fault = ""
        self.dirty = False
        self.stage_present = False
        self.boot = "12345678-1234-1234-1234-123456789abc"

    def open(self): self.opens += 1
    def close(self): self.closed = True
    def read_file(self, name, maximum):
        values = {"/etc/dcentrald.toml": self.original, "/etc/dcentos/board_target": b"am1-s9\n",
                  "/proc/sys/kernel/random/boot_id": self.boot.encode()}
        return values[name]

    def stage(self, directory, files):
        self.session = directory.rsplit("-", 1)[1]
        self.staged = dict(files)

    def run(self, command, timeout=30):
        self.calls.append((command, timeout))
        if command.startswith("if [ -x /data/dcentrald"):
            return 0, "/usr/local/bin/dcentrald\n/etc/dcentrald.toml\n"
        if command.startswith(". " + ex.BINDING):
            path = shlex.split(command)[-2]
            data = self.original if path.endswith(".toml") else b"fixed executable"
            mode = "644" if path.endswith(".toml") else "755"
            return 0, "1:2:0:0:" + mode + ":1:" + str(len(data)) + ":100:" + hashlib.sha256(data).hexdigest()
        if command.startswith(ex.LOCK + " -- sh -c "):
            if "for phase in census work" in command:
                self.stage_present = True
            return 0, ""
        if command == "sh " + ex.S82 + " stop":
            return (1, "private worker/password") if self.fault == "stop" else (0, "")
        if command == "sh " + ex.LATCH + " status":
            return 0, "latched\n" if self.dirty else "clear\n"
        if " firstlight-restore " in command:
            if self.restore_refused or self.dirty or not self.stage_present:
                return 1, "retained proof missing"
            self.stage_present = False
            return 0, ""
        if " firstlight-census " in command or " firstlight-work " in command:
            self.phase = "census" if " firstlight-census " in command else "work"
            if self.fault == self.phase:
                self.dirty = True
                return 1, "private target failure"
            if self.fault == "latch": self.dirty = True
            return 0, ""
        if command.startswith("tail -c "):
            report = reports()[0 if self.phase == "census" else 1]
            report["session"] = self.session
            if self.fault == "report": report["source"] = "idle_presence"
            if self.fault == "deadline" and self.phase == "work": report["maximum_owner_seconds"] = 59
            return 0, line(self.phase, report).decode()
        raise AssertionError("unexpected target command: " + command)


def execute(target, path, **kwargs):
    return ex.execute_firstlight(target, workspace=path, pool_url="stratum+tcp://tester.invalid:3333",
                                 worker="private.worker", pool_password="private-password", confirm=True, **kwargs)


def test_complete_phase_sequence_and_restored_redacted_bundle(tmp_path):
    target = Target()
    bundle = execute(target, tmp_path / "trial")
    assert target.closed and not target.stage_present and target.original == ORIGINAL
    commands = [command for command, _ in target.calls]
    phases = [command.split(" firstlight-")[1].split()[0] for command in commands if " firstlight-" in command]
    assert phases == ["census", "work", "restore"]
    assert all(timeout >= 150 for command, timeout in target.calls if " firstlight-" in command)
    assert b"private-password" in target.staged["work.toml"]
    assert b"private-password" not in target.staged["census.toml"]
    assert all(secret not in json.dumps(bundle) for secret in ("private.worker", "private-password", target.session))
    state = json.loads((tmp_path / "trial/state.json").read_text())
    assert state["state"] == "restored_idle" and set(state["reports"]) == {"census", "work"}


@pytest.mark.parametrize("fault", ["census", "work", "latch"])
def test_failed_owner_or_latch_retains_stage_and_never_claims_restore(tmp_path, fault):
    target = Target(); target.fault = fault
    with pytest.raises(FirstlightError): execute(target, tmp_path / "trial")
    state = json.loads((tmp_path / "trial/state.json").read_text())
    assert state["state"] == "interrupted" and state["restore_status"] == "refused_or_unconfirmed"
    assert target.stage_present and target.closed
    assert not (tmp_path / "trial/bundle.json").exists()


@pytest.mark.parametrize("fault", ["report", "deadline"])
def test_bad_observation_still_attempts_checked_restore_without_bundle(tmp_path, fault):
    target = Target(); target.fault = fault
    with pytest.raises(FirstlightError): execute(target, tmp_path / "trial")
    assert not target.stage_present
    state = json.loads((tmp_path / "trial/state.json").read_text())
    assert state["state"] == "restored_idle"
    assert not (tmp_path / "trial/bundle.json").exists()


def test_failed_initial_stop_never_stages_or_starts_work(tmp_path):
    target = Target(); target.fault = "stop"
    with pytest.raises(FirstlightError, match="checked idle stop") as error:
        execute(target, tmp_path / "trial")
    assert "password" not in str(error.value)
    assert target.session is None and not target.stage_present
    assert not any(" firstlight-" in command for command, _ in target.calls)


def test_deliberate_restore_retry_does_not_repeat_census_or_work(tmp_path):
    target = Target(); target.restore_refused = True
    with pytest.raises(FirstlightError): execute(target, tmp_path / "trial")
    target.restore_refused = False
    target.calls.clear()
    result = ex.restore_firstlight(target, workspace=tmp_path / "trial", confirm=True)
    assert result["state"] == "restored_idle" and result["work_acceptance"] == "not_inferred"
    assert not any(" firstlight-work " in command or " firstlight-census " in command for command, _ in target.calls)
    previous = target.opens
    with pytest.raises(FirstlightError, match="already completed"):
        ex.restore_firstlight(target, workspace=tmp_path / "trial", confirm=True)
    assert target.opens == previous


def test_foreign_boot_or_local_original_drift_cannot_restore(tmp_path):
    target = Target(); target.restore_refused = True
    with pytest.raises(FirstlightError): execute(target, tmp_path / "trial")
    target.restore_refused = False
    target.boot = "abcdefab-1234-1234-1234-123456789abc"
    with pytest.raises(FirstlightError, match="foreign or stale"):
        ex.restore_firstlight(target, workspace=tmp_path / "trial", confirm=True)
    assert target.stage_present
    (tmp_path / "trial/original.toml").write_bytes(b"changed local snapshot")
    previous = target.opens
    with pytest.raises(FirstlightError, match="original/context"):
        ex.restore_firstlight(target, workspace=tmp_path / "trial", confirm=True)
    assert target.opens == previous


def test_no_operation_consent_or_existing_workspace_opens_no_connection(tmp_path):
    target = Target()
    with pytest.raises(FirstlightError):
        ex.execute_firstlight(target, workspace=tmp_path / "trial", pool_url="", worker="")
    with pytest.raises(FirstlightError): execute(target, tmp_path)
    assert target.opens == 0
