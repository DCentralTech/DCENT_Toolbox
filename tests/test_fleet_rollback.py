# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-18 FLEET-ROLLBACK lane: batch fleet rollback core + CLI arg matrix.

Every test is pure/offline: no network, no root, no subprocess (the CLI
tests monkeypatch :func:`resolve_rollback_bin` and the runner seams).
The twin-farm end-to-end proof lives separately in
internal development notes.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import fleet as cli_fleet
from dcent_toolbox.core import fleet_rollback as fr
from dcent_toolbox.core.fleet_batch import BATCH_EXIT_ABORTED, BATCH_EXIT_ALL_FAILED, BATCH_EXIT_FULL_SUCCESS, BATCH_EXIT_PARTIAL


# ---------------------------------------------------------------------------
# Fixtures: real dcent-rollback --targets documents (pinned shapes, not
# mocks of our own parser — the probe JSON format is the tool's contract)
# ---------------------------------------------------------------------------


def _doc(board: str, topology: str, targets: list[dict]) -> dict:
    return {
        "board_target": board,
        "storage_topology": topology,
        "class_semantics": "semantics line",
        "update_job_states": [],
        "targets": targets,
    }


PROBE_ZYNQ_ELIGIBLE = _doc("am2-s19j", "redundant_slots", [
    {
        "kind": "zynq_slot_flip", "target_id": "slot:1", "state": "eligible",
        "reason": None, "provenance": "boot selector firmware=2",
        "env_key": "firmware", "env_value_current": "2",
        "env_value_target": "1", "target_slot_mtd": "/dev/mtd7",
    },
])

PROBE_ZYNQ_ELIGIBLE_BOOTSLOT = _doc("am1-s9", "redundant_slots", [
    {
        "kind": "zynq_slot_flip", "target_id": "slot:2", "state": "eligible",
        "reason": None, "provenance": "boot selector bootslot=1",
        "env_key": "bootslot", "env_value_current": "1",
        "env_value_target": "2", "target_slot_mtd": "/dev/mtd8",
    },
])

PROBE_OTA_VERIFIED_PLUS_SLOT = _doc("am2-s19j", "redundant_slots", [
    {
        "kind": "am2_native_env_replay", "target_id": "ota-native:20261015T2100",
        "state": "verified_previous",
        "reason": None, "provenance": "update package sha256 abcd",
        "env_value_target": "1", "target_slot_mtd": "/dev/mtd7",
    },
    {
        "kind": "zynq_slot_flip", "target_id": "slot:1", "state": "eligible",
        "reason": None, "env_key": "firmware", "env_value_current": "2",
        "env_value_target": "1",
    },
])

PROBE_OTA_UNKNOWN_PLUS_SLOT = _doc("am2-s19j", "redundant_slots", [
    {
        "kind": "am2_native_env_replay", "target_id": "ota-native:broken",
        "state": "unknown", "reason": "receipt unparsable (boom)",
    },
    {
        "kind": "zynq_slot_flip", "target_id": "slot:1", "state": "eligible",
        "reason": None, "env_key": "firmware", "env_value_current": "2",
        "env_value_target": "1",
    },
])

PROBE_BB_NOT_ELIGIBLE = _doc("am3-bb", "external_media_only", [
    {
        "kind": "media_swap_back", "target_id": "external_media_only",
        "state": "not_eligible",
        "reason": "Boots from external media: the physical rollback is "
                  "removing/swapping the media or restoring the verified "
                  "bootenv backup the first-install capsule preserved.",
    },
])

PROBE_AML_NOT_ELIGIBLE = _doc("am3-aml-s21", "single_slot", [
    {
        "kind": "single_slot_no_ab", "target_id": "single_slot",
        "state": "not_eligible",
        "reason": "Piggyback into the stock rootfs window: no second slot.",
    },
])

PROBE_CV_NOT_ELIGIBLE = _doc("cv1835", "unknown", [
    {
        "kind": "unknown_class", "target_id": "unknown",
        "state": "not_eligible",
        "reason": "Storage topology unknown or evidence-only.",
    },
])

PROBE_ZYNQ_UNKNOWN_SELECTOR = _doc("am2-s19j", "redundant_slots", [
    {
        "kind": "zynq_slot_flip", "target_id": "slot:unknown",
        "state": "unknown",
        "reason": "no slot selector key is set in the boot environment",
    },
])

PROBE_ZYNQ_SELECTOR_CONFLICT = _doc("am2-s19j", "redundant_slots", [
    {
        "kind": "zynq_slot_flip", "target_id": "slot:unknown",
        "state": "unknown",
        "reason": "selector keys disagree: firmware=1, bootslot=2",
    },
])

# The device executor's own output grammar (pinned markers).
EXEC_OUT_SLOT_OK = (
    "Rollback prepared: firmware=1 (/dev/mtd7 verified intact); "
    "fw_setenv_status=0.\nReboot to start the previous slot image.\n"
    "Rollback committed. Reboot the device to start the previous image:\n"
)
EXEC_OUT_OTA_OK = (
    "Native rollback prepared: firmware=1; complete previous environment "
    "verified; fw_setenv_status=0.\nReboot to start the previous native image.\n"
)
EXEC_OUT_VERIFICATION_REFUSED = (
    "rollback target slot verification REFUSED\n"
    "dcent-rollback: executor REFUSED: the previous image could not be verified intact"
)
EXEC_OUT_PLAN_STALE = (
    "dcent-rollback: plan rejected: device state drifted (env or slots changed since the probe)"
)
EXEC_OUT_UNCHANGED = "Rollback was not committed; the original selector remains unchanged."
EXEC_OUT_INDETERMINATE = (
    "Rollback environment result is indeterminate; the journal remains for inspection."
)


# ---------------------------------------------------------------------------
# Eligibility parsing (the rail's probe document -> the batch's matrix)
# ---------------------------------------------------------------------------


def test_parse_eligibility_zynq_eligible():
    row = fr.parse_eligibility("127.0.0.1", json.dumps(PROBE_ZYNQ_ELIGIBLE))
    assert row.state == "eligible" and row.submit is True
    assert row.kind == "zynq_slot_flip" and row.target_id == "slot:1"
    assert row.env_key == "firmware"
    assert row.env_value_current == "2" and row.env_value_target == "1"
    assert row.board == "am2-s19j" and row.topology == "redundant_slots"
    assert fr.rollback_state(row) == "rollback"


def test_parse_eligibility_verified_previous_beats_eligible():
    row = fr.parse_eligibility("127.0.0.1", json.dumps(PROBE_OTA_VERIFIED_PLUS_SLOT))
    assert row.state == "verified_previous" and row.submit is True
    assert row.kind == "am2_native_env_replay"
    assert row.target_id == "ota-native:20261015T2100"


def test_parse_eligibility_skips_unknown_to_eligible():
    row = fr.parse_eligibility("127.0.0.1", json.dumps(PROBE_OTA_UNKNOWN_PLUS_SLOT))
    assert row.state == "eligible" and row.submit is True
    assert row.kind == "zynq_slot_flip"


def test_parse_eligibility_not_eligible_classes_submitted_for_tool_refusal():
    # The batch hands not_eligible targets to the tool so the TOOL's own
    # gate delivers the refusal (admission is never duplicated here).
    for probe, board in (
        (PROBE_BB_NOT_ELIGIBLE, "am3-bb"),
        (PROBE_AML_NOT_ELIGIBLE, "am3-aml-s21"),
        (PROBE_CV_NOT_ELIGIBLE, "cv1835"),
    ):
        row = fr.parse_eligibility("127.0.0.9", json.dumps(probe))
        assert row.state == "not_eligible" and row.submit is True
        assert row.board == board
        assert fr.rollback_state(row) == "not_eligible"


def test_parse_eligibility_unknown_never_submitted():
    # UNKNOWN-STATE LAW: a null-field plan is never submitted.
    for probe in (PROBE_ZYNQ_UNKNOWN_SELECTOR, PROBE_ZYNQ_SELECTOR_CONFLICT):
        row = fr.parse_eligibility("127.0.0.1", json.dumps(probe))
        assert row.state == "unknown" and row.submit is False
        assert row.kind == "" and row.target_id == ""
        assert row.reason  # the probe's own reason stays visible
        assert fr.rollback_state(row) == "unknown"


def test_parse_eligibility_unparsable_is_unreachable_never_green():
    row = fr.parse_eligibility("127.0.0.1", "not json at all")
    assert row.state == "unreachable" and row.submit is False
    assert "unparsable" in row.reason
    row2 = fr.parse_eligibility("127.0.0.1", json.dumps({"targets": "nope"}))
    assert row2.state == "unreachable" and row2.submit is False


def test_parse_eligibility_kind_pin_restricts_submission():
    row = fr.parse_eligibility(
        "127.0.0.1", json.dumps(PROBE_OTA_VERIFIED_PLUS_SLOT),
        kind_pin="zynq_slot_flip",
    )
    assert row.kind == "zynq_slot_flip" and row.state == "eligible"
    row2 = fr.parse_eligibility(
        "127.0.0.1", json.dumps(PROBE_ZYNQ_ELIGIBLE), kind_pin="am2_native_env_replay",
    )
    # No pinned-kind target exists: representative (zynq) is unknown to the
    # pin and must not be submitted under the wrong kind.
    assert row2.submit is False


def test_pick_best_target_empty_and_no_target():
    best, state = fr._pick_best_target([])
    assert best is None and state == "no_target"
    best2, state2 = fr._pick_best_target([{"kind": "x", "state": "unknown", "target_id": "y"}])
    assert best2 is None and state2 == "unknown"


def test_build_eligibility_matrix_provider_failure_is_unreachable():
    def boom(_target):
        raise RuntimeError("probe transport died")

    rows = fr.build_eligibility_matrix(
        [fr.BatchTarget("127.0.0.1")], boom
    )
    assert rows[0].state == "unreachable" and rows[0].submit is False


# ---------------------------------------------------------------------------
# States documents (the dry-run zero-contact eligibility source)
# ---------------------------------------------------------------------------


def test_load_states_documents_directory(tmp_path: Path):
    d = tmp_path / "states"
    d.mkdir()
    (d / "127.0.0.1.json").write_text(json.dumps(PROBE_ZYNQ_ELIGIBLE))
    (d / "127.0.0.2.json").write_text(json.dumps(PROBE_BB_NOT_ELIGIBLE))
    m = fr.load_states_documents(d, [])
    assert set(m) == {"127.0.0.1", "127.0.0.2"}
    assert json.loads(m["127.0.0.1"])["board_target"] == "am2-s19j"


def test_load_states_documents_single_file_mapping(tmp_path: Path):
    f = tmp_path / "states.json"
    f.write_text(json.dumps({
        "127.0.0.1": PROBE_ZYNQ_ELIGIBLE,
        "127.0.0.2": json.dumps(PROBE_BB_NOT_ELIGIBLE),
    }))
    m = fr.load_states_documents(f, [])
    assert set(m) == {"127.0.0.1", "127.0.0.2"}


def test_load_states_documents_missing_or_garbage_is_empty(tmp_path: Path):
    assert fr.load_states_documents(None, []) == {}
    assert fr.load_states_documents(tmp_path / "absent", []) == {}
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert fr.load_states_documents(bad, []) == {}


# ---------------------------------------------------------------------------
# Verdict + readback classification mapping
# ---------------------------------------------------------------------------


def test_verdict_mapping():
    assert fr.verdict_for_exit_code(0) == "rolled_back"
    assert fr.verdict_for_exit_code(21) == "not_eligible"
    assert fr.verdict_for_exit_code(22) == "plan_stale"
    assert fr.verdict_for_exit_code(23) == "executor_refused"
    assert fr.verdict_for_exit_code(24) == "executor_unavailable"
    assert fr.verdict_for_exit_code(None) == "timeout"
    assert fr.verdict_for_exit_code(77) == "exit_77"


def test_readback_classification_requires_executor_marker():
    # A bare rc 0 with no executor marker is NEVER a success claim.
    assert fr.parse_readback_classification("rolled_back", EXEC_OUT_SLOT_OK) == "committed"
    assert fr.parse_readback_classification("rolled_back", EXEC_OUT_OTA_OK) == "committed"
    assert fr.parse_readback_classification("rolled_back", "") == "not_reached"
    assert fr.parse_readback_classification("rolled_back", "some other output") == "not_reached"
    assert fr.parse_readback_classification(
        "executor_refused", EXEC_OUT_VERIFICATION_REFUSED
    ) == "verification_refused"
    assert fr.parse_readback_classification("plan_stale", EXEC_OUT_PLAN_STALE) == "not_reached"
    assert fr.parse_readback_classification("rolled_back", EXEC_OUT_UNCHANGED) == "unchanged"
    assert fr.parse_readback_classification("rolled_back", EXEC_OUT_INDETERMINATE) == "indeterminate"


def test_success_requires_committed_readback():
    ok = fr.RollbackDeviceResult(
        ip="127.0.0.1", verdict="rolled_back", readback=fr.READBACK_COMMITTED,
    )
    bare = fr.RollbackDeviceResult(ip="127.0.0.2", verdict="rolled_back")
    assert ok.success and not ok.quarantined
    assert not bare.success and bare.quarantined  # rc-0-no-proof is a quarantine


def test_dry_run_rows_are_never_quarantined():
    r = fr.RollbackDeviceResult(
        ip="127.0.0.1", verdict="dry_run_refused", dry_run=True,
    )
    assert not r.quarantined and not r.success


# ---------------------------------------------------------------------------
# Command construction (every rail gate stays in the argv)
# ---------------------------------------------------------------------------


def test_probe_command_shape():
    t = fr.BatchTarget("127.0.0.1", ssh_port=2222)
    cmd = fr.build_probe_command(t, "/bin/dcent-rollback", "miner", "/id/key")
    assert cmd[:3] == ["/bin/dcent-rollback", "--targets", "127.0.0.1"]
    assert cmd[cmd.index("--ssh-port") + 1] == "2222"
    assert cmd[cmd.index("--ssh-user") + 1] == "miner"
    assert cmd[cmd.index("--identity") + 1] == "/id/key"
    assert "--execute" not in cmd and "--yes" not in cmd  # read-only


def test_execute_command_carries_every_gate():
    t = fr.BatchTarget("127.0.0.1", ssh_port=2222)
    cmd = fr.build_execute_command(
        t, "/bin/dcent-rollback", "zynq_slot_flip", "slot:1", "miner", "/id/key"
    )
    assert cmd[cmd.index("--execute") + 1] == "127.0.0.1"
    assert cmd[cmd.index("--kind") + 1] == "zynq_slot_flip"
    assert cmd[cmd.index("--target-id") + 1] == "slot:1"
    assert "--yes" in cmd
    assert cmd[cmd.index("--ssh-port") + 1] == "2222"
    assert cmd[cmd.index("--ssh-user") + 1] == "miner"
    assert cmd[cmd.index("--identity") + 1] == "/id/key"


# ---------------------------------------------------------------------------
# Dry-run law (module-enforced: no subprocess may exist in this path)
# ---------------------------------------------------------------------------


def test_dry_run_missing_states_refuses_every_target(tmp_path: Path):
    targets = [fr.BatchTarget("127.0.0.1"), fr.BatchTarget("127.0.0.2")]
    report = fr.run_batch_rollback(
        targets, rollback_bin="/bin/dcent-rollback", dry_run=True,
    )
    assert report.dry_run is True
    assert all(r.verdict == fr.VERDICT_DRY_RUN_REFUSED for r in report.results)
    assert all(r.state == "no_state" for r in report.plan_rows)
    assert fr.rollback_batch_exit_code(report) == BATCH_EXIT_ALL_FAILED


def test_dry_run_states_matrix_and_exit_codes(tmp_path: Path):
    states = tmp_path / "states"
    states.mkdir()
    (states / "127.0.0.1.json").write_text(json.dumps(PROBE_ZYNQ_ELIGIBLE))
    (states / "127.0.0.2.json").write_text(json.dumps(PROBE_BB_NOT_ELIGIBLE))
    (states / "127.0.0.3.json").write_text(json.dumps(PROBE_ZYNQ_UNKNOWN_SELECTOR))
    (states / "127.0.0.4.json").write_text(json.dumps(PROBE_OTA_VERIFIED_PLUS_SLOT))
    report = fr.run_batch_rollback(
        [fr.BatchTarget(ip) for ip in ("127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4")],
        rollback_bin="/bin/dcent-rollback",
        dry_run=True, states_path=states,
    )
    by_ip = {r.ip: r for r in report.results}
    assert by_ip["127.0.0.1"].verdict == fr.VERDICT_DRY_RUN_PLANNED
    assert by_ip["127.0.0.4"].verdict == fr.VERDICT_DRY_RUN_PLANNED
    assert by_ip["127.0.0.4"].kind == "am2_native_env_replay"
    # not_eligible is SUBMITTED (the tool's own gate refuses); the state
    # column carries the truth — convert grammar, admission never duplicated.
    assert by_ip["127.0.0.2"].verdict == fr.VERDICT_DRY_RUN_PLANNED
    assert by_ip["127.0.0.2"].state == "not_eligible"
    assert by_ip["127.0.0.3"].verdict == fr.VERDICT_DRY_RUN_REFUSED
    assert "no slot selector" in by_ip["127.0.0.3"].detail
    assert fr.rollback_batch_exit_code(report) == BATCH_EXIT_PARTIAL


def test_dry_run_never_spawns_a_subprocess(tmp_path: Path, monkeypatch):
    # The DRY-RUN LAW, enforced: any subprocess in this path is a bug.
    states = tmp_path / "states"
    states.mkdir()
    (states / "127.0.0.1.json").write_text(json.dumps(PROBE_ZYNQ_ELIGIBLE))
    monkeypatch.setattr(fr.subprocess, "run",
        lambda *a, **k: pytest.fail("dry-run spawned a subprocess"))
    report = fr.run_batch_rollback(
        [fr.BatchTarget("127.0.0.1")], rollback_bin="/definitely/not/run",
        dry_run=True, states_path=states,
    )
    assert report.results[0].verdict == fr.VERDICT_DRY_RUN_PLANNED
    assert fr.rollback_batch_exit_code(report) == BATCH_EXIT_FULL_SUCCESS


# ---------------------------------------------------------------------------
# Live orchestration via the runner seam: isolation, abort, exit codes
# ---------------------------------------------------------------------------


def _result(ip: str, verdict: str, *, readback=fr.READBACK_COMMITTED,
            kind="zynq_slot_flip", state="eligible") -> fr.RollbackDeviceResult:
    return fr.RollbackDeviceResult(
        ip=ip, kind=kind, target_id="slot:1", state=state, phase="execute",
        executed=True, verdict=verdict, readback=readback, detail="fixture",
    )


def _runner_factory(outcomes: dict[str, object]):
    """outcomes: {ip: verdict-word | RollbackDeviceResult | Exception}."""
    def runner(target, *_a, **_k):
        outcome = outcomes.get(target.ip, "rolled_back")
        if isinstance(outcome, Exception):
            raise outcome
        if isinstance(outcome, fr.RollbackDeviceResult):
            return outcome
        res = _result(target.ip, str(outcome))
        res.label = target.label
        return res
    return runner


def test_live_full_success_exit_zero():
    targets = [fr.BatchTarget(f"127.0.0.{i}") for i in (1, 2, 3)]
    report = fr.run_batch_rollback(
        targets, rollback_bin="/bin/dcent-rollback",
        device_runner=_runner_factory({}),
    )
    assert len(report.rolled_back) == 3
    assert fr.rollback_batch_exit_code(report) == BATCH_EXIT_FULL_SUCCESS


def test_live_isolation_one_failure_never_aborts_others():
    targets = [fr.BatchTarget(f"127.0.0.{i}") for i in (1, 2, 3)]
    report = fr.run_batch_rollback(
        targets, rollback_bin="/bin/dcent-rollback",
        max_parallel=1,  # force the failing device BEFORE the later ones
        device_runner=_runner_factory({
            "127.0.0.1": RuntimeError("device shell exploded"),
            "127.0.0.2": "executor_refused",
        }),
    )
    by_ip = {r.ip: r for r in report.results}
    assert by_ip["127.0.0.1"].verdict == "executor_error"
    assert by_ip["127.0.0.2"].verdict == "executor_refused"
    assert by_ip["127.0.0.2"].quarantined
    assert by_ip["127.0.0.3"].success  # isolation: later device still ran
    assert fr.rollback_batch_exit_code(report) == BATCH_EXIT_PARTIAL


def test_live_probe_failures_are_pre_contact_quarantines():
    targets = [fr.BatchTarget(f"127.0.0.{i}") for i in (1, 2)]
    report = fr.run_batch_rollback(
        targets, rollback_bin="/bin/dcent-rollback",
        device_runner=_runner_factory({
            "127.0.0.1": fr.RollbackDeviceResult(
                ip="127.0.0.1", phase="probe", executed=False, exit_code=10,
                verdict="ssh_failed", detail="probe: SSH probe failed",
            ),
            "127.0.0.2": fr.RollbackDeviceResult(
                ip="127.0.0.2", state="unknown", phase="plan", executed=False,
                verdict="unknown", detail="not submitted: selector keys disagree",
            ),
        }),
    )
    assert all(not r.executed for r in report.results)
    assert len(report.quarantine) == 2
    assert all(r.verdict in fr.PRE_CONTACT_VERDICTS for r in report.results)
    assert fr.rollback_batch_exit_code(report) == BATCH_EXIT_ALL_FAILED


def test_live_abort_marks_unlaunched_devices():
    targets = [fr.BatchTarget(f"127.0.0.{i}") for i in (1, 2, 3, 4)]
    abort = fr.AbortEvent()

    class AbortAfterFirst:
        def __init__(self):
            self.seen = 0

        def __call__(self, target, *_a, **_k):
            self.seen += 1
            if self.seen >= 2:
                abort.set()  # SIGINT lands mid-wave-2: wave 3 never launches
            return _result(target.ip, "rolled_back")

    report = fr.run_batch_rollback(
        targets, rollback_bin="/bin/dcent-rollback", max_parallel=2,
        abort_event=abort, device_runner=AbortAfterFirst(),
    )
    verdicts = [r.verdict for r in report.results]
    assert verdicts.count(fr.VERDICT_ABORTED_NOT_STARTED) >= 1
    assert "rolled_back" in verdicts  # launched devices were allowed to finish
    assert report.aborted is True
    assert fr.rollback_batch_exit_code(report) == BATCH_EXIT_ABORTED


def test_live_not_eligible_via_tool_is_mid_batch_data_not_an_abort():
    targets = [fr.BatchTarget(f"127.0.0.{i}") for i in (1, 2)]
    report = fr.run_batch_rollback(
        targets, rollback_bin="/bin/dcent-rollback", max_parallel=1,
        device_runner=_runner_factory({
            "127.0.0.1": fr.RollbackDeviceResult(
                ip="127.0.0.1", kind="media_swap_back", state="not_eligible",
                phase="execute", executed=True, exit_code=21,
                verdict="not_eligible", detail="not eligible: media swap-back",
            ),
        }),
    )
    assert report.results[0].success is False
    assert report.results[1].success is True
    assert fr.rollback_batch_exit_code(report) == BATCH_EXIT_PARTIAL


# ---------------------------------------------------------------------------
# Report rendering + files
# ---------------------------------------------------------------------------


def test_report_table_and_files(tmp_path: Path):
    targets = [fr.BatchTarget("127.0.0.1", label="t1-good"),
               fr.BatchTarget("127.0.0.2", label="t2-corrupt")]
    report = fr.run_batch_rollback(
        targets, rollback_bin="/bin/dcent-rollback",
        device_runner=_runner_factory({
            "127.0.0.2": fr.RollbackDeviceResult(
                ip="127.0.0.2", label="t2-corrupt", kind="zynq_slot_flip",
                state="eligible", phase="execute", executed=True, exit_code=23,
                verdict="executor_refused",
                readback=fr.READBACK_VERIFICATION_REFUSED,
                detail="executor REFUSED: the previous image could not be verified intact",
            ),
        }),
    )
    text = fr.render_report_table(report)
    assert "Fleet batch rollback" in text
    assert "t1-good" in text and "t2-corrupt" in text
    assert "QUARANTINE" in text
    assert "mid-journey" in text  # executor_refused is mid-journey
    assert "verification_refused" in text
    out = tmp_path / "report"
    jp, tp = fr.write_report(report, out)
    doc = json.loads(jp.read_text())
    assert doc["kind"] == "batch-rollback-report"
    assert doc["summary"]["rolled_back"] == 1
    assert doc["summary"]["quarantined"] == 1
    assert doc["quarantine"] == ["127.0.0.2"]
    assert tp.read_text().startswith("=== Fleet batch rollback")
    assert fr.rollback_batch_exit_code(report) == BATCH_EXIT_PARTIAL


# ---------------------------------------------------------------------------
# CLI arg matrix (run_rollback) — every refusal gate, no network
# ---------------------------------------------------------------------------


def _ns(**overrides) -> argparse.Namespace:
    base = dict(
        plan_targets="127.0.0.1,127.0.0.2",
        dry_run=False,
        max_parallel=2,
        continue_on_error=False,
        states=None,
        kind=None,
        identity=None,
        ssh_user="root",
        timeout=30,
        output_dir=None,
        yes=False,
        output_format="table",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def test_cli_empty_targets_refused(capsys, monkeypatch):
    monkeypatch.setattr(cli_fleet, "resolve_rollback_bin", lambda: "/bin/dcent-rollback")
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_rollback(_ns(plan_targets="   "))
    assert exc.value.code == 2
    assert "No targets" in capsys.readouterr().out


def test_cli_missing_rollback_bin_refused(capsys, monkeypatch):
    monkeypatch.setattr(cli_fleet, "resolve_rollback_bin", lambda: None)
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_rollback(_ns())
    assert exc.value.code == 2
    assert "dcent-rollback not found" in capsys.readouterr().out


def test_cli_dry_run_requires_states(capsys, monkeypatch):
    monkeypatch.setattr(cli_fleet, "resolve_rollback_bin", lambda: "/bin/dcent-rollback")
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_rollback(_ns(dry_run=True))
    assert exc.value.code == 2
    assert "saved probe documents" in capsys.readouterr().out


def test_cli_dry_run_with_states_runs_and_reports(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(cli_fleet, "resolve_rollback_bin", lambda: "/bin/dcent-rollback")
    states = tmp_path / "states"
    states.mkdir()
    (states / "127.0.0.1.json").write_text(json.dumps(PROBE_ZYNQ_ELIGIBLE))
    (states / "127.0.0.2.json").write_text(json.dumps(PROBE_ZYNQ_UNKNOWN_SELECTOR))
    out_dir = tmp_path / "dry-report"
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_rollback(_ns(
            dry_run=True, states=str(states), output_dir=str(out_dir),
        ))
    assert exc.value.code == BATCH_EXIT_PARTIAL
    out = capsys.readouterr().out
    assert "DRY RUN" in out and "dry_run_planned" in out and "dry_run_refused" in out
    assert (out_dir / "batch-report.json").is_file()
    assert (out_dir / "batch-report.txt").is_file()


def test_cli_live_requires_yes(capsys, monkeypatch):
    monkeypatch.setattr(cli_fleet, "resolve_rollback_bin", lambda: "/bin/dcent-rollback")
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_rollback(_ns())
    assert exc.value.code == 3
    assert "--yes" in capsys.readouterr().out


def test_cli_live_happy_and_partial_exit_codes(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(cli_fleet, "resolve_rollback_bin", lambda: "/bin/dcent-rollback")

    def fake_run(*args, **kw):
        targets = args[0] if args else kw["targets"]
        return fr.run_batch_rollback(
            targets, rollback_bin="/bin/dcent-rollback",
            device_runner=_runner_factory(
                {"127.0.0.2": "executor_refused"}
            ),
        )

    monkeypatch.setattr(cli_fleet, "run_batch_rollback", fake_run)
    out_dir = tmp_path / "live-report"
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_rollback(_ns(yes=True, output_dir=str(out_dir)))
    assert exc.value.code == BATCH_EXIT_PARTIAL
    out = capsys.readouterr().out
    assert "QUARANTINE" in out and "executor_refused" in out
    doc = json.loads((out_dir / "batch-report.json").read_text())
    assert doc["summary"]["rolled_back"] == 1
    assert doc["summary"]["quarantined"] == 1


def test_cli_continue_on_error_is_acknowledged_default(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(cli_fleet, "resolve_rollback_bin", lambda: "/bin/dcent-rollback")
    monkeypatch.setattr(
        cli_fleet, "run_batch_rollback",
        lambda *args, **kw: fr.run_batch_rollback(
            args[0] if args else kw["targets"],
            rollback_bin="/bin/dcent-rollback",
            device_runner=_runner_factory({}),
        ),
    )
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_rollback(_ns(
            yes=True, continue_on_error=True, output_dir=str(tmp_path / "o"),
        ))
    assert exc.value.code == BATCH_EXIT_FULL_SUCCESS
    assert "acknowledged" in capsys.readouterr().out


def test_cli_kind_pin_passes_through(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(cli_fleet, "resolve_rollback_bin", lambda: "/bin/dcent-rollback")
    captured = {}

    def fake_run(*args, **kw):
        captured.update(kw)
        targets = args[0] if args else kw["targets"]
        return fr.run_batch_rollback(
            targets, rollback_bin="/bin/dcent-rollback",
            device_runner=_runner_factory({}),
        )

    monkeypatch.setattr(cli_fleet, "run_batch_rollback", fake_run)
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_rollback(_ns(
            yes=True, kind="am2_native_env_replay",
            output_dir=str(tmp_path / "o"),
        ))
    assert exc.value.code == BATCH_EXIT_FULL_SUCCESS
    assert captured["kind_pin"] == "am2_native_env_replay"


# ---------------------------------------------------------------------------
# TUI wrapper registry entry
# ---------------------------------------------------------------------------


def test_tui_wrapper_registers_fleet_rollback():
    from dcent_toolbox.tui.tools.wrappers import fleet as tui_fleet

    names = [entry.spec.name for entry in tui_fleet.ENTRIES]
    assert "fleet-rollback" in names
    spec = next(e.spec for e in tui_fleet.ENTRIES if e.spec.name == "fleet-rollback")
    assert spec.risk == "destructive" and spec.has_plan_mode is True
    assert spec.category == "fleet"
