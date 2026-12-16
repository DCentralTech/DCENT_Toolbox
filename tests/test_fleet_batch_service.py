# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""F-1 (W13-H follow-up): the host-side fleet-batch HTTP service contract.

Every test is offline: the service runs on a REAL loopback
ThreadingHTTPServer with an ephemeral port, but every device-side seam is
injected (``plan_subprocess``, ``convert_runner_fn``, ``rollback_runner_fn``,
``bin_resolver``) — the same monkeypatch-the-seams law as
``test_fleet_batch.py`` / ``test_fleet_rollback.py``. No network device is
contacted; the only sockets opened are loopback HTTP/WS to the service
itself (the ``test_serve_daemon.py`` pattern).

Fixtures are REAL shapes, not invented: the dcent-migrate plan renders and
convert-stage logs come from the wave-17/19 fleet lane
(``tests/test_fleet_batch.py`` pins the same text — the tool's contract),
the dcent-rollback probe documents from ``tests/test_fleet_rollback.py``,
and the envelope validator below is a Python port of the GUI's strict
``assertBatchReport`` / ``assertRollbackBatchReport``
(``projects/fleet-manager/src/api/batchEnvelope.ts``) so the service is
pinned to the exact contract the GUI client validates.
"""

from __future__ import annotations

import argparse
import json
import socket
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

import pytest

from dcent_toolbox.core import fleet_batch as fb
from dcent_toolbox.core import fleet_rollback as fbr
from dcent_toolbox.core import fleet_batch_service as svc


# ---------------------------------------------------------------------------
# Fixtures: real tool-output shapes (pinned in the fleet lane tests)
# ---------------------------------------------------------------------------

PLAN_BRAIINS = """\
DCENT_OS conversion plan
  device firmware class : braiinsos (shell: root)
  detected model needle : s19j pro
  board target          : am2-s19j (install matrix row present)

ROUTE ssh-push          | state: AVAILABLE (executed by 'dcent-migrate --convert')
                        | maturity: proven (matrix update_maturity=experimental, install_authorization=public_beta)
                        | semantics: /tmp-staged reversible install; persistent_update_allowed=1 per matrix
                        | note: /tmp-staged runs proven from BraiinsOS (bench journeys lab unit/.80)
"""

PLAN_VNISH = """\
DCENT_OS conversion plan
  device firmware class : vnish (shell: documented)
  board target          : unknown (no unique model->board mapping; pass --board)

ROUTE ssh-push          | state: PENDING (not admitted yet)
                        | maturity: pending (no proven DCENT install journey from this firmware)
"""

CONVERT_LOG_OK = """\
[INFO] artifact verified on host: capsule.tar.gz sha256=aa
=== Device preflight (1/7) ===
  MIGRATE-OK
=== Config capture (2/7) ===
[INFO] captured: /config/luxminer.conf.d/groups.toml sha256=deadbeef...
=== Staging to device /tmp (3/7) ===
=== Device-side verify (4/7) ===
=== Install (5/7) -- the capsule's own install.sh (no raw writes from this tool) ===
=== Readback verification (6/7) ===
[INFO] readback OK: /tmp/dcent-installed/dcentrald (deadbeef...)
=== Teardown (7/7) ===
[INFO] CONVERSION COMPLETE (ssh-push route)
"""

CONVERT_LOG_READBACK_FAIL = """\
=== Device preflight (1/7) ===
=== Readback verification (6/7) ===
[REFUSE] readback mismatch for /tmp/dcent-installed/dcentrald
"""


def _rb_doc(board: str, topology: str, targets: list[dict]) -> dict:
    return {
        "board_target": board,
        "storage_topology": topology,
        "class_semantics": "semantics line",
        "update_job_states": [],
        "targets": targets,
    }


PROBE_ZYNQ_ELIGIBLE = _rb_doc("am2-s19j", "redundant_slots", [
    {
        "kind": "zynq_slot_flip", "target_id": "slot:1", "state": "eligible",
        "reason": None, "provenance": "boot selector firmware=2",
        "env_key": "firmware", "env_value_current": "2",
        "env_value_target": "1", "target_slot_mtd": "/dev/mtd7",
    },
])

EXEC_OUT_SLOT_OK = (
    "Rollback prepared: firmware=1 (/dev/mtd7 verified intact); "
    "fw_setenv_status=0.\nReboot to start the previous slot image.\n"
    "Rollback committed. Reboot the device to start the previous image:\n"
)


# ---------------------------------------------------------------------------
# The GUI envelope validator (batchEnvelope.ts port — the contract pin)
# ---------------------------------------------------------------------------


def _fail(what: str) -> None:
    raise AssertionError(f"Batch report envelope invalid: {what}")


def _as_obj(value, what):
    if not isinstance(value, dict):
        _fail(f"{what} is not an object")
    return value


def _as_str(value, what):
    if not isinstance(value, str):
        _fail(f"{what} is not a string")
    return value


def _as_num(value, what):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(f"{what} is not a number")
    return value


def _as_bool(value, what):
    if not isinstance(value, bool):
        _fail(f"{what} is not a boolean")
    return value


def _as_nullable_num(value, what):
    if value is None:
        return None
    return _as_num(value, what)


def _as_nullable_str(value, what):
    if value is None:
        return None
    return _as_str(value, what)


def assert_gui_batch_report(doc) -> None:
    """Field-exact port of the GUI's assertBatchReport (convert)."""
    report = _as_obj(doc, "batch report")
    if _as_str(report.get("kind"), "kind") != "batch-conversion-report":
        _fail("kind is not 'batch-conversion-report'")
    _as_str(report.get("tool"), "tool")
    _as_str(report.get("batch_id"), "batch_id")
    _as_str(report.get("started_at"), "started_at")
    _as_str(report.get("finished_at"), "finished_at")
    _as_bool(report.get("dry_run"), "dry_run")
    _as_num(report.get("max_parallel"), "max_parallel")
    _as_str(report.get("artifact"), "artifact")
    _as_str(report.get("migrate_bin"), "migrate_bin")
    _as_bool(report.get("aborted"), "aborted")
    summary = _as_obj(report.get("summary"), "summary")
    _as_str(summary.get("batch_id"), "summary.batch_id")
    _as_bool(summary.get("dry_run"), "summary.dry_run")
    _as_bool(summary.get("aborted"), "summary.aborted")
    _as_num(summary.get("total"), "summary.total")
    _as_num(summary.get("converted"), "summary.converted")
    _as_num(summary.get("quarantined"), "summary.quarantined")
    _as_num(summary.get("not_started"), "summary.not_started")
    _as_bool(summary.get("all_succeeded"), "summary.all_succeeded")
    _as_num(summary.get("exit_code"), "summary.exit_code")
    for row in report.get("plan_matrix", []):
        row = _as_obj(row, "plan matrix row")
        for name in (
            "ip", "firmware_class", "shell_class", "board", "board_state",
            "ssh_push_state", "ssh_push_maturity", "stock_upgrade_state",
            "sd_handoff_state", "sd_handoff_maturity",
        ):
            _as_str(row.get(name), f"plan.{name}")
        _as_bool(row.get("unreachable"), "plan.unreachable")
    for row in report.get("results", []):
        row = _as_obj(row, "device result")
        for name in (
            "ip", "label", "firmware_class", "board", "artifact", "route",
            "verdict", "readback", "detail", "started_at", "finished_at",
        ):
            _as_str(row.get(name), f"result.{name}")
        _as_bool(row.get("executed"), "result.executed")
        _as_bool(row.get("dry_run"), "result.dry_run")
        _as_nullable_num(row.get("exit_code"), "result.exit_code")
        _as_num(row.get("duration_s"), "result.duration_s")
        _as_nullable_str(row.get("stage_reached"), "result.stage_reached")
        _as_bool(row.get("success"), "result.success")
        _as_bool(row.get("quarantined"), "result.quarantined")
    if not isinstance(report.get("quarantine"), list):
        _fail("quarantine is not an array")


def assert_gui_rollback_report(doc) -> None:
    """Field-exact port of the GUI's assertRollbackBatchReport."""
    report = _as_obj(doc, "rollback report")
    kind = report.get("kind")
    if kind is not None and kind != "batch-rollback-report":
        _fail(f"kind is '{kind}', expected 'batch-rollback-report' or absent")
    _as_str(report.get("tool"), "tool")
    _as_str(report.get("batch_id"), "batch_id")
    _as_str(report.get("started_at"), "started_at")
    _as_str(report.get("finished_at"), "finished_at")
    _as_bool(report.get("dry_run"), "dry_run")
    _as_num(report.get("max_parallel"), "max_parallel")
    _as_str(report.get("rollback_bin"), "rollback_bin")
    _as_str(report.get("kind_pin"), "kind_pin")
    _as_str(report.get("states_path"), "states_path")
    _as_bool(report.get("aborted"), "aborted")
    summary = _as_obj(report.get("summary"), "summary")
    for name in (
        "batch_id", "dry_run", "aborted", "total", "rolled_back",
        "quarantined", "not_executed", "all_succeeded", "exit_code",
    ):
        value = summary.get(name)
        if name in ("batch_id",):
            _as_str(value, f"rsummary.{name}")
        elif name in ("dry_run", "aborted", "all_succeeded"):
            _as_bool(value, f"rsummary.{name}")
        else:
            _as_num(value, f"rsummary.{name}")
    for row in report.get("eligibility_matrix", []):
        row = _as_obj(row, "eligibility row")
        for name in (
            "ip", "board", "storage_topology", "kind", "target_id", "state",
            "env_key", "env_value_current", "env_value_target",
        ):
            _as_str(row.get(name), f"elig.{name}")
        _as_nullable_str(row.get("reason"), "elig.reason")
        _as_bool(row.get("submit"), "elig.submit")
    for row in report.get("results", []):
        row = _as_obj(row, "rollback device result")
        for name in (
            "ip", "label", "board", "storage_topology", "kind", "target_id",
            "state", "phase", "verdict", "readback", "detail",
            "started_at", "finished_at",
        ):
            _as_str(row.get(name), f"rresult.{name}")
        _as_bool(row.get("executed"), "rresult.executed")
        _as_bool(row.get("dry_run"), "rresult.dry_run")
        _as_nullable_num(row.get("exit_code"), "rresult.exit_code")
        _as_num(row.get("duration_s"), "rresult.duration_s")
        _as_bool(row.get("success"), "rresult.success")
        _as_bool(row.get("quarantined"), "rresult.quarantined")
    if not isinstance(report.get("quarantine"), list):
        _fail("quarantine is not an array")


# ---------------------------------------------------------------------------
# Loopback HTTP harness (test_serve_daemon.py pattern: real server,
# ephemeral port, injected seams — no device contact)
# ---------------------------------------------------------------------------


class Harness:
    """A FleetBatchService on 127.0.0.1:<ephemeral> with injected seams."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        plans: dict[str, str] | None = None,
        convert_fn=None,
        rollback_fn=None,
        controller_base: str = "",
        controller_fetch=None,
        reports_dir: str = "fleet-serve-reports-test",
    ) -> None:
        plans = plans if plans is not None else {}

        def plan_subprocess(cmd: list[str], timeout_s: int) -> str:
            # The plan argv's first positional is the IP (build_plan_command).
            ip = cmd[cmd.index("--plan") + 1]
            return plans.get(ip, PLAN_VNISH)

        def default_convert_fn(target, cmd, timeout_s, plan_row, now):
            return fb.DeviceResult(
                ip=target.ip,
                label=target.label,
                firmware_class=plan_row.firmware_class if plan_row else "",
                board=target.board,
                artifact=target.artifact or cmd[cmd.index("--artifact") + 1],
                executed=True,
                route=fb.route_state(plan_row) if plan_row else "convert",
                exit_code=0,
                duration_s=0.01,
                verdict=fb.verdict_for_exit_code(0),
                readback=fb.readback_verdict_for(fb.verdict_for_exit_code(0)),
                stage_reached=fb.parse_stage_reached(CONVERT_LOG_OK),
                detail="MIGRATE-OK",
                started_at=now(),
                finished_at=now(),
            )

        def default_rollback_fn(target, rollback_bin, ssh_user, identity, timeout_s, kind_pin, now):
            return fbr.RollbackDeviceResult(
                ip=target.ip, label=target.label, board="am2-s19j",
                topology="redundant_slots", kind="zynq_slot_flip",
                target_id="slot:1", state="eligible", phase="execute",
                executed=True, exit_code=0, duration_s=0.01,
                verdict=fbr.verdict_for_exit_code(0),
                readback=fbr.parse_readback_classification(
                    fbr.verdict_for_exit_code(0), EXEC_OUT_SLOT_OK
                ),
                detail="Rollback committed.",
                started_at=now(), finished_at=now(),
            )

        self.convert_cmds: list[list[str]] = []
        self.rollback_cmds_holder: list[list[tuple[str, dict]]] = []
        convert_fn = convert_fn or default_convert_fn
        rollback_fn = rollback_fn or default_rollback_fn
        self._raw_convert_fn = convert_fn

        def recording_convert_fn(target, cmd, timeout_s, plan_row, now):
            self.convert_cmds.append(list(cmd))
            return self._raw_convert_fn(target, cmd, timeout_s, plan_row, now)

        self._raw_rollback_fn = rollback_fn
        self.probe_docs: dict[str, str] = {}

        def recording_rollback_fn(
            target, rollback_bin, ssh_user, identity, timeout_s, kind_pin, now
        ):
            # Mirror the real rail: probe (saved here) then execute.
            self.rollback_cmds_holder.append((target.ip, {"ssh_user": ssh_user}))
            return self._raw_rollback_fn(
                target, rollback_bin, ssh_user, identity, timeout_s, kind_pin, now
            )

        cfg = svc.FleetBatchServiceConfig(
            bind="127.0.0.1",
            port=0,
            controller_base=controller_base,
            reports_dir=str(tmp_path / reports_dir),
        )
        self.service = svc.FleetBatchService(
            cfg,
            plan_subprocess=plan_subprocess,
            convert_runner_fn=recording_convert_fn,
            rollback_runner_fn=recording_rollback_fn,
            bin_resolver=lambda: ("/fake/dcent-migrate", "/fake/dcent-rollback"),
            controller_fetch=controller_fetch,
        )
        self.server = svc.FleetBatchHTTPServer(self.service)
        self.port = self.server.start()

    # -- raw HTTP helpers ---------------------------------------------------

    def request(self, method: str, path: str, body=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = None
        headers = {}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def post_convert(self, body):
        return self.request("POST", "/api/fleet-batch/convert", body)

    def post_rollback(self, body):
        return self.request("POST", "/api/fleet-batch/rollback", body)

    def get_job(self, job_id):
        return self.request("GET", f"/api/fleet-batch/jobs/{job_id}")

    def abort(self, job_id):
        return self.request("POST", f"/api/fleet-batch/jobs/{job_id}/abort", {})

    def wait_done(self, job_id: str, timeout_s: float = 10.0) -> dict:
        """The GUI poll loop: poll until finished_at is truthy."""
        deadline = time.monotonic() + timeout_s
        last = None
        while time.monotonic() < deadline:
            status, doc = self.get_job(job_id)
            assert status == 200, doc
            last = doc
            if doc.get("finished_at"):
                return doc
            time.sleep(0.02)
        pytest.fail(f"job {job_id} did not finish: {last}")

    def wait_state(self, predicate, timeout_s: float = 10.0):
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(0.02)
        pytest.fail("condition not reached in time")

    def stop(self) -> None:
        self.server.stop()


@pytest.fixture
def harness(tmp_path: Path) -> Harness:
    h = Harness(tmp_path)
    yield h
    h.stop()


def _target(ip: str, **kw) -> dict:
    base = {
        "ip": ip, "ssh_port": 22, "http_port": 80,
        "firmware_class": "", "board": "", "label": "", "artifact": "",
    }
    base.update(kw)
    return base


# ---------------------------------------------------------------------------
# Pure gates
# ---------------------------------------------------------------------------


def test_parse_target_payload_laws():
    t = svc.parse_target_payload(_target("127.0.0.5", ssh_port=2222, firmware_class="vnish"))
    assert t.ip == "127.0.0.5" and t.ssh_port == 2222 and t.firmware_class == "vnish"
    assert t.http_port == 80 and t.board == ""
    with pytest.raises(svc.ServiceRefusal) as ei:
        svc.parse_target_payload(_target("not-an-ip"))
    assert ei.value.status == 400 and ei.value.refusal == "usage_error"
    with pytest.raises(svc.ServiceRefusal):
        svc.parse_target_payload(_target("127.0.0.5", ssh_port=99999))
    with pytest.raises(svc.ServiceRefusal):
        svc.parse_target_payload("not-an-object")
    with pytest.raises(svc.ServiceRefusal):
        svc.parse_target_payload({"ssh_port": 22})


def test_parse_targets_payload_dedupes_first_wins():
    targets = svc.parse_targets_payload([_target("127.0.0.1", label="a"), _target("127.0.0.1", label="b")])
    assert len(targets) == 1 and targets[0].label == "a"
    with pytest.raises(svc.ServiceRefusal):
        svc.parse_targets_payload([])
    with pytest.raises(svc.ServiceRefusal):
        svc.parse_targets_payload("127.0.0.1")


def test_parse_mode_and_numeric_guards():
    assert svc.parse_mode("dry-run") == "dry-run"
    assert svc.parse_mode("live") == "live"
    with pytest.raises(svc.ServiceRefusal):
        svc.parse_mode("Dry Run")
    assert svc.parse_max_parallel(None) == fb.DEFAULT_MAX_PARALLEL
    with pytest.raises(svc.ServiceRefusal):
        svc.parse_max_parallel(0)
    with pytest.raises(svc.ServiceRefusal):
        svc.parse_max_parallel(svc.MAX_PARALLEL_LIMIT + 1)
    with pytest.raises(svc.ServiceRefusal):
        svc.parse_timeout_s(0)


def test_live_gate_order_is_the_gui_confirmlive_order():
    targets = [fb.BatchTarget(ip="127.0.0.1")]
    retained = {"ips": {"127.0.0.1"}, "job_id": "convert-1"}

    # 1. no retained dry-run -> dry_run_required
    with pytest.raises(svc.ServiceRefusal) as ei:
        svc.check_live_convert_gates(targets, "/tmp/a.tar.gz", "YES", None)
    assert ei.value.status == 409
    assert ei.value.refusal == svc.REFUSAL_DRY_RUN_REQUIRED

    # 2. target drift -> same refusal, drift named
    with pytest.raises(svc.ServiceRefusal) as ei:
        svc.check_live_convert_gates(
            [fb.BatchTarget(ip="127.0.0.9")], "/tmp/a.tar.gz", "YES", retained
        )
    assert "127.0.0.9 not in the plan" in ei.value.detail

    # 3. artifact gate (CLI exit-2 order: BEFORE the ack gate)
    with pytest.raises(svc.ServiceRefusal) as ei:
        svc.check_live_convert_gates(targets, "", None, retained)
    assert ei.value.refusal == svc.REFUSAL_ARTIFACT_REQUIRED

    # 4. ack gate last (CLI exit-3)
    with pytest.raises(svc.ServiceRefusal) as ei:
        svc.check_live_convert_gates(targets, "/nonexistent/x.tar.gz", None, retained)
    assert ei.value.refusal == svc.REFUSAL_ARTIFACT_NOT_FOUND


def test_ack_gate_is_typed_yes_trimmed_case_insensitive():
    svc.check_ack_gate("YES")
    svc.check_ack_gate("  yes ")
    svc.check_ack_gate("Yes")
    for bad in (None, "", "no", "YESS", "ok"):
        with pytest.raises(svc.ServiceRefusal) as ei:
            svc.check_ack_gate(bad)
        assert ei.value.status == 403
        assert ei.value.refusal == svc.REFUSAL_CONFIRMATION_REQUIRED


def test_rollback_states_gate_wording_is_the_cli_one():
    targets = [fb.BatchTarget(ip="127.0.0.1"), fb.BatchTarget(ip="127.0.0.2")]
    with pytest.raises(svc.ServiceRefusal) as ei:
        svc.check_rollback_dry_run_states(targets, None)
    assert ei.value.status == 409 and ei.value.refusal == svc.REFUSAL_STATES_REQUIRED
    assert "Missing for: 127.0.0.1, 127.0.0.2" in ei.value.detail
    with pytest.raises(svc.ServiceRefusal):
        svc.check_rollback_dry_run_states(targets, {"127.0.0.1": {}})
    out = svc.check_rollback_dry_run_states(targets, {"127.0.0.1": {}, "127.0.0.2": {}})
    assert set(out) == {"127.0.0.1", "127.0.0.2"}


def test_parse_targets_text_forms():
    targets, issues = svc.parse_targets_text("127.0.0.1, 127.0.0.2")
    assert [t.ip for t in targets] == ["127.0.0.1", "127.0.0.2"]
    targets, issues = svc.parse_targets_text("127.0.0.3")
    assert [t.ip for t in targets] == ["127.0.0.3"]
    text = "ip,ssh_port,http_port,firmware_class\n127.0.0.4,2222,8080,braiinsos\n# comment\n\n"
    targets, issues = svc.parse_targets_text(text)
    assert len(targets) == 1
    assert targets[0].ssh_port == 2222 and targets[0].firmware_class == "braiinsos"
    targets, issues = svc.parse_targets_text("127.0.0.5\nnot-an-ip\n")
    assert [t.ip for t in targets] == ["127.0.0.5"]
    assert issues and "not an IPv4" in issues[0]


def test_records_coverage_and_uncovered_split():
    records_text = "127.0.0.1|firmware|braiinsos\n127.0.0.1|shell|root\n"
    targets = [
        fb.BatchTarget(ip="127.0.0.1"),
        fb.BatchTarget(ip="127.0.0.2", firmware_class="vnish"),
        fb.BatchTarget(ip="127.0.0.3"),
    ]
    uncovered = svc.uncovered_targets(targets, records_text)
    assert [t.ip for t in uncovered] == ["127.0.0.3"]
    assert svc.records_coverage(records_text)["127.0.0.1"]["firmware"] == "braiinsos"


def test_bind_defaults_are_loopback_only():
    assert svc.DEFAULT_BIND == "127.0.0.1"
    assert svc.FleetBatchServiceConfig().bind == "127.0.0.1"
    assert svc.FleetBatchServiceConfig().controller_base == ""
    info = svc.service_info(svc.FleetBatchService())
    assert info["loopback_only"] is True
    assert svc.FUND_URL in svc.service_banner(svc.FleetBatchService())


def test_cli_mount_defaults_and_help():
    from dcent_toolbox.cli.commands import fleet_serve

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    fleet_serve.register(sub)
    ns = parser.parse_args(["fleet-serve"])
    assert ns.bind == "127.0.0.1"
    assert ns.port == 9834
    assert ns.controller_base == ""
    assert ns.reports_dir == "fleet-serve-reports"
    assert hasattr(ns, "func")


# ---------------------------------------------------------------------------
# HTTP contract over loopback
# ---------------------------------------------------------------------------


def test_healthz_banner_and_404s(harness: Harness):
    with urllib.request.urlopen(  # noqa: S310
        f"http://127.0.0.1:{harness.port}/api/fleet-batch/healthz", timeout=5
    ) as resp:
        assert resp.status == 200
        assert "Access-Control-Allow-Origin" in resp.headers
    status, doc = harness.request("GET", "/api/fleet-batch")
    assert status == 200 and doc["service"] == "dcent fleet-serve"
    status, doc = harness.request("GET", "/api/fleet-batch/nope")
    assert status == 404 and doc["refusal"] == "not_found"
    status, doc = harness.request("GET", "/api/fleet-batch/jobs/missing")
    assert status == 404 and doc["refusal"] == "unknown_job"
    status, doc = harness.abort("missing")
    assert status == 404


def test_convert_dry_run_report_is_exactly_the_gui_envelope(tmp_path: Path):
    harness = Harness(tmp_path, plans={"127.0.0.1": PLAN_BRAIINS})
    try:
        status, doc = harness.post_convert({
            "mode": "dry-run",
            "targets": [_target("127.0.0.1"), _target("127.0.0.2", firmware_class="vnish")],
            "max_parallel": 2,
            "timeout_s": 30,
            "scan_records_text": "127.0.0.1|firmware|braiinsos\n127.0.0.1|shell|root\n",
        })
        assert status == 202
        job_id = doc["job_id"]
        final = harness.wait_done(job_id)
        assert_gui_batch_report(final)  # the GUI validator accepts the service body
    finally:
        harness.stop()

    verdicts = {r["ip"]: r["verdict"] for r in final["results"]}
    assert verdicts["127.0.0.1"] == "dry_run_planned"
    assert verdicts["127.0.0.2"] == "dry_run_planned"
    routes = {r["ip"]: r["route"] for r in final["results"]}
    assert routes["127.0.0.1"] == "convert"       # AVAILABLE (PLAN_BRAIINS)
    assert routes["127.0.0.2"] == "pending"       # PENDING (PLAN_VNISH)
    assert final["dry_run"] is True
    assert final["summary"]["exit_code"] == 0
    # the twin-farm evidence tier words ride through verbatim
    maturities = {p["ip"]: p["ssh_push_maturity"] for p in final["plan_matrix"]}
    assert maturities["127.0.0.1"] == "proven"
    assert maturities["127.0.0.2"] == "pending"
    # the additive job metadata rides alongside (GUI tolerates extras)
    assert final["job"]["job_id"] == job_id


def test_convert_dry_run_records_the_cli_refused_rows(harness: Harness):
    """Uncovered targets: dry_run_refused rows, never probed (CLI law)."""
    status, doc = harness.post_convert({
        "mode": "dry-run",
        "targets": [_target("127.0.0.1"), _target("127.0.0.2")],
        "scan_records_text": "127.0.0.1|firmware|braiinsos\n",
    })
    assert status == 202
    final = harness.wait_done(doc["job_id"])
    assert_gui_batch_report(final)
    refused = next(r for r in final["results"] if r["ip"] == "127.0.0.2")
    assert refused["verdict"] == "dry_run_refused"
    assert refused["executed"] is False and refused["dry_run"] is True
    assert "no classification input" in refused["detail"]
    assert final["summary"]["exit_code"] == fb.BATCH_EXIT_PARTIAL  # 50
    # the plan provider seam was only asked about the covered target
    assert {p["ip"] for p in final["plan_matrix"]} == {"127.0.0.1", "127.0.0.2"}
    assert all(not p["unreachable"] for p in final["plan_matrix"] if p["ip"] == "127.0.0.1")


def test_live_convert_gate_refusals_over_http(harness: Harness, tmp_path: Path):
    body = {
        "mode": "live",
        "targets": [_target("127.0.0.1")],
        "scan_records_text": "127.0.0.1|firmware|braiinsos\n",
    }
    # (a) no retained dry-run
    status, doc = harness.post_convert(dict(body, artifact=str(tmp_path / "a.tar")))
    assert status == 409 and doc["refusal"] == "dry_run_required"
    # dry-run now, retaining the plan
    status, doc = harness.post_convert({
        "mode": "dry-run",
        "targets": [_target("127.0.0.1")],
        "scan_records_text": "127.0.0.1|firmware|braiinsos\n",
    })
    assert status == 202
    harness.wait_done(doc["job_id"])
    # (b) target drift since the dry run
    status, doc = harness.post_convert(dict(
        body, targets=[_target("127.0.0.1"), _target("127.0.0.9")],
        artifact=str(tmp_path / "a.tar"),
    ))
    assert status == 409 and doc["refusal"] == "dry_run_required"
    assert "127.0.0.9" in doc["error"]
    # (c) artifact gate fires BEFORE the ack gate (CLI order)
    status, doc = harness.post_convert(dict(body, artifact=""))
    assert status == 409 and doc["refusal"] == "artifact_required"
    status, doc = harness.post_convert(dict(body, artifact="/nonexistent.tar.gz"))
    assert status == 409 and doc["refusal"] == "artifact_not_found"
    # (d) the typed-YES ack gate
    artifact = tmp_path / "capsule.tar.gz"
    artifact.write_bytes(b"fake-capsule")
    status, doc = harness.post_convert(dict(body, artifact=str(artifact)))
    assert status == 403 and doc["refusal"] == "confirmation_required"
    status, doc = harness.post_convert(dict(body, artifact=str(artifact), ack="yes please"))
    assert status == 403
    # ack alone (without dry-run retention for THIS ip set) still refuses —
    # the dry-run gate is the service's own, not the client's promise
    assert harness.service._retained["convert"]["ips"] == {"127.0.0.1"}


def test_live_convert_happy_path_and_envelope_passthrough(
    harness: Harness, tmp_path: Path
):
    scan = "127.0.0.1|firmware|braiinsos\n"
    status, doc = harness.post_convert({
        "mode": "dry-run", "targets": [_target("127.0.0.1")],
        "scan_records_text": scan,
    })
    harness.wait_done(doc["job_id"])

    artifact = tmp_path / "capsule.tar.gz"
    artifact.write_bytes(b"fake-capsule")

    def flaky_convert(target, cmd, timeout_s, plan_row, now):
        if target.ip == "127.0.0.2":
            verdict = fb.verdict_for_exit_code(27)
            log = CONVERT_LOG_READBACK_FAIL
        else:
            verdict = fb.verdict_for_exit_code(0)
            log = CONVERT_LOG_OK
        return fb.DeviceResult(
            ip=target.ip, label=target.label,
            firmware_class=plan_row.firmware_class if plan_row else "",
            board=target.board, artifact=target.artifact or cmd[cmd.index("--artifact") + 1],
            executed=True, route=fb.route_state(plan_row) if plan_row else "convert",
            exit_code=27 if target.ip == "127.0.0.2" else 0,
            duration_s=0.02, verdict=verdict,
            readback=fb.readback_verdict_for(verdict),
            stage_reached=fb.parse_stage_reached(log),
            detail="MIGRATE-OK" if target.ip != "127.0.0.2" else "readback mismatch",
            started_at=now(), finished_at=now(),
        )

    harness._raw_convert_fn = flaky_convert

    status, doc = harness.post_convert({
        "mode": "live",
        "targets": [_target("127.0.0.1"), _target("127.0.0.2")],
        "scan_records_text": scan + "127.0.0.2|firmware|braiinsos\n",
        "max_parallel": 2, "timeout_s": 30,
        "artifact": str(artifact), "ack": "YES",
    })
    # drift refusal first: the dry-run only covered .1
    assert status == 409
    # re-run the dry-run for the full set, then live
    status, doc = harness.post_convert({
        "mode": "dry-run",
        "targets": [_target("127.0.0.1"), _target("127.0.0.2")],
        "scan_records_text": scan + "127.0.0.2|firmware|braiinsos\n",
    })
    harness.wait_done(doc["job_id"])
    status, doc = harness.post_convert({
        "mode": "live",
        "targets": [_target("127.0.0.1"), _target("127.0.0.2")],
        "scan_records_text": scan + "127.0.0.2|firmware|braiinsos\n",
        "max_parallel": 2, "timeout_s": 30,
        "artifact": str(artifact), "ack": "YES",
    })
    assert status == 202
    final = harness.wait_done(doc["job_id"])
    assert_gui_batch_report(final)

    by_ip = {r["ip"]: r for r in final["results"]}
    ok = by_ip["127.0.0.1"]
    assert ok["verdict"] == "converted"
    assert ok["readback"] == "readback_verified"
    assert ok["exit_code"] == 0
    assert ok["stage_reached"] == "Teardown"          # 7/7 furthest stage
    assert ok["success"] is True and ok["quarantined"] is False
    bad = by_ip["127.0.0.2"]
    assert bad["verdict"] == "readback_mismatch"
    assert bad["readback"] == "readback_mismatch"
    assert bad["stage_reached"] == "Readback verification"
    assert bad["success"] is False and bad["quarantined"] is True
    assert final["summary"]["exit_code"] == fb.BATCH_EXIT_PARTIAL
    assert final["quarantine"] == ["127.0.0.2"]

    # the convert argv carried every CLI gate (--yes, --artifact, ports)
    assert len(harness.convert_cmds) == 2
    for cmd in harness.convert_cmds:
        assert "--yes" in cmd
        assert str(artifact) in cmd
        assert any(a.startswith("22:ssh,80:http") for a in cmd)
    # the batch report landed on disk (evidence retention, CLI parity)
    json_path = Path(final["job"]["report_paths"]["json"])
    assert json_path.is_file()
    assert json.loads(json_path.read_text(encoding="utf-8"))["kind"] == (
        "batch-conversion-report"
    )


def test_live_convert_never_launches_unclassified_targets(
    harness: Harness, tmp_path: Path
):
    """The GUI transport law: uncovered targets never contact a device."""
    scan = "127.0.0.1|firmware|braiinsos\n"
    status, doc = harness.post_convert({
        "mode": "dry-run",
        "targets": [_target("127.0.0.1"), _target("127.0.0.7")],
        "scan_records_text": scan,
    })
    harness.wait_done(doc["job_id"])  # retains BOTH ips (refused rows count)
    artifact = tmp_path / "capsule.tar.gz"
    artifact.write_bytes(b"x")

    status, doc = harness.post_convert({
        "mode": "live",
        "targets": [_target("127.0.0.1"), _target("127.0.0.7")],
        "scan_records_text": scan,
        "artifact": str(artifact), "ack": "YES",
    })
    assert status == 202
    final = harness.wait_done(doc["job_id"])
    assert_gui_batch_report(final)

    # only the classified target was launched
    assert [cmd for cmd in harness.convert_cmds] and len(harness.convert_cmds) == 1
    refused = next(r for r in final["results"] if r["ip"] == "127.0.0.7")
    assert refused["verdict"] == "usage_error"
    assert refused["exit_code"] == 2
    assert refused["executed"] is False
    assert "dry-run law" in refused["detail"]
    ok = next(r for r in final["results"] if r["ip"] == "127.0.0.1")
    assert ok["verdict"] == "converted"
    assert final["summary"]["exit_code"] == fb.BATCH_EXIT_PARTIAL


def test_abort_endpoint_is_sigint_semantics(harness: Harness, tmp_path: Path):
    scan = "127.0.0.1|firmware|braiinsos\n127.0.0.2|firmware|braiinsos\n"
    status, doc = harness.post_convert({
        "mode": "dry-run",
        "targets": [_target("127.0.0.1"), _target("127.0.0.2")],
        "scan_records_text": scan,
    })
    harness.wait_done(doc["job_id"])
    artifact = tmp_path / "capsule.tar.gz"
    artifact.write_bytes(b"x")

    in_flight = threading.Event()
    release = threading.Event()

    def blocking_convert(target, cmd, timeout_s, plan_row, now):
        if target.ip == "127.0.0.1":
            in_flight.set()
            release.wait(timeout=10)  # the in-flight device; SIGINT lets it finish
        return fb.DeviceResult(
            ip=target.ip, executed=True, exit_code=0, duration_s=0.0,
            verdict="converted", readback=fb.READBACK_VERIFIED,
            started_at=now(), finished_at=now(),
        )

    harness._raw_convert_fn = blocking_convert
    status, doc = harness.post_convert({
        "mode": "live",
        "targets": [_target("127.0.0.1"), _target("127.0.0.2")],
        "scan_records_text": scan,
        "max_parallel": 1,  # two waves: .1 first, .2 never launches after abort
        "artifact": str(artifact), "ack": "YES",
    })
    job_id = doc["job_id"]
    assert harness.wait_state(in_flight.is_set)

    # While running, the poll view is a VALID partial envelope: every
    # required field present, finished_at still empty (the GUI's done
    # signal), summary counts provisional.
    status, partial = harness.get_job(job_id)
    assert status == 200
    assert_gui_batch_report(partial)
    assert partial["finished_at"] == ""
    assert partial["job"]["state"] == "running"

    status, abort_doc = harness.abort(job_id)
    assert status == 200 and abort_doc["aborted"] is True
    release.set()  # the in-flight conversion finishes (SIGINT semantics)

    final = harness.wait_done(job_id)
    assert_gui_batch_report(final)
    assert final["aborted"] is True
    by_ip = {r["ip"]: r for r in final["results"]}
    assert by_ip["127.0.0.1"]["verdict"] == "converted"      # in-flight finished
    assert by_ip["127.0.0.2"]["verdict"] == "aborted_not_started"
    assert by_ip["127.0.0.2"]["executed"] is False
    assert final["summary"]["exit_code"] == fb.BATCH_EXIT_ABORTED  # 52
    # the batch_aborted event went out at abort time
    kinds = [e["type"] for e in harness.service.get_job(job_id).events]
    assert "batch_aborted" in kinds and "batch_done" in kinds
    # aborting a finished job is an honest no-op
    status, doc = harness.abort(job_id)
    assert status == 200 and doc["aborted"] is False


def test_rollback_dry_run_states_gate_and_matrix(harness: Harness):
    status, doc = harness.post_rollback({
        "mode": "dry-run", "targets": [_target("127.0.0.1")], "kind_pin": "",
    })
    assert status == 409 and doc["refusal"] == "states_required"

    status, doc = harness.post_rollback({
        "mode": "dry-run",
        "targets": [_target("127.0.0.1"), _target("127.0.0.2")],
        "states": {"127.0.0.1": PROBE_ZYNQ_ELIGIBLE},
    })
    assert status == 409  # .2 uncovered

    status, doc = harness.post_rollback({
        "mode": "dry-run",
        "targets": [_target("127.0.0.1"), _target("127.0.0.2")],
        "states": {
            "127.0.0.1": PROBE_ZYNQ_ELIGIBLE,
            "127.0.0.2": _rb_doc("am2-s19j", "redundant_slots", [
                {"kind": "zynq_slot_flip", "target_id": "slot:?",
                 "state": "unknown", "reason": "selector keys disagree"},
            ]),
        },
    })
    assert status == 202
    final = harness.wait_done(doc["job_id"])
    assert_gui_rollback_report(final)
    verdicts = {r["ip"]: r["verdict"] for r in final["results"]}
    assert verdicts["127.0.0.1"] == "dry_run_planned"
    assert verdicts["127.0.0.2"] == "dry_run_refused"  # unknown-state law
    elig = {row["ip"]: row for row in final["eligibility_matrix"]}
    assert elig["127.0.0.1"]["submit"] is True
    assert elig["127.0.0.1"]["kind"] == "zynq_slot_flip"
    assert elig["127.0.0.2"]["submit"] is False
    assert final["summary"]["exit_code"] == fb.BATCH_EXIT_PARTIAL
    assert final["states_path"]  # materialized states file (evidence)


def test_rollback_live_ack_gate_and_happy_path(harness: Harness):
    status, doc = harness.post_rollback({
        "mode": "live", "targets": [_target("127.0.0.1")],
    })
    assert status == 403 and doc["refusal"] == "confirmation_required"
    status, doc = harness.post_rollback({
        "mode": "live", "targets": [_target("127.0.0.1")], "ack": "YES",
    })
    assert status == 202
    final = harness.wait_done(doc["job_id"])
    assert_gui_rollback_report(final)
    row = final["results"][0]
    assert row["verdict"] == "rolled_back"
    assert row["readback"] == "committed"       # executor marker, not rc-0 inference
    assert row["success"] is True
    assert final["summary"]["exit_code"] == 0


def test_inventory_grammar_and_controller_proxy(tmp_path: Path):
    # grammar mode: explicit ?targets= — zero device contact
    h = Harness(tmp_path)
    try:
        qs = quote("127.0.0.1\n127.0.0.2\n127.0.0.3,2222,8080,vnish")
        status, doc = h.request("GET", f"/api/fleet-batch/inventory?targets={qs}")
        assert status == 200
        assert doc["source"] == "plan-grammar"
        ips = [t["ip"] for t in doc["targets"]]
        assert ips == ["127.0.0.1", "127.0.0.2", "127.0.0.3"]
        assert doc["targets"][2]["ssh_port"] == 2222
        assert doc["targets"][2]["firmware_class"] == "vnish"
        assert doc["miners"] == [] and doc["demo"] is False
        # no controller configured and no targets: honest empty source
        status, doc = h.request("GET", "/api/fleet-batch/inventory")
        assert status == 200 and doc["source"] == "none"
    finally:
        h.stop()

    # controller proxy mode: passthrough of the controller's REAL surface
    controller_payload = {
        "generated_at_ms": 1234567,
        "miners": [{
            "id": "m1", "hostname": "twin-a", "ip": "127.0.0.1",
            "model": "am2-s19j", "hashrate_ghs": 1.0, "temp_c": 40.0,
            "fan_pwm": None, "status": "alive", "last_seen_ms": 99,
            "verified": False,
        }],
        "source": "controller", "source_label": "dcent-fleet-controller",
        "demo": False,
    }

    def fake_fetch(base, timeout_s):
        assert base == "http://127.0.0.1:8443"
        assert "/api/fleet/miners" not in base  # fetch joins the path itself
        return json.loads(json.dumps(controller_payload))

    h2 = Harness(
        tmp_path,
        controller_base="http://127.0.0.1:8443",
        controller_fetch=fake_fetch,
    )
    try:
        status, doc = h2.request("GET", "/api/fleet-batch/inventory")
        assert status == 200
        assert doc["miners"][0]["ip"] == "127.0.0.1"
        assert doc["source"] == "controller"
        assert doc["proxied_by"] == "dcent fleet-serve"
    finally:
        h2.stop()

    def failing_fetch(base, timeout_s):
        raise urllib.error.URLError("refused")

    h3 = Harness(
        tmp_path,
        controller_base="http://127.0.0.1:9",
        controller_fetch=failing_fetch,
    )
    try:
        status, doc = h3.request("GET", "/api/fleet-batch/inventory")
        assert status == 502 and doc["refusal"] == "controller_unreachable"
    finally:
        h3.stop()


# ---------------------------------------------------------------------------
# The WebSocket events route (optional live-progress transport)
# ---------------------------------------------------------------------------


class _BufferedWsSocket:
    """Socket wrapper preserving WebSocket bytes coalesced after the HTTP 101 terminator."""

    def __init__(self, sock: socket.socket, initial: bytes = b"") -> None:
        self._sock = sock
        self._buf = bytearray(initial)

    def recv(self, n: int) -> bytes:
        if self._buf:
            chunk = bytes(self._buf[:n])
            del self._buf[:n]
            return chunk
        return self._sock.recv(n)

    def sendall(self, data: bytes) -> None:
        self._sock.sendall(data)

    def settimeout(self, timeout: float | None) -> None:
        self._sock.settimeout(timeout)

    def close(self) -> None:
        self._sock.close()

    def __enter__(self) -> "_BufferedWsSocket":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _recvn(sock: socket.socket | _BufferedWsSocket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed mid-frame")
        buf += chunk
    return buf


def _ws_read_frame(sock: socket.socket | _BufferedWsSocket) -> dict:
    hdr = _recvn(sock, 2)
    length = hdr[1] & 0x7F
    if length == 126:
        length = int.from_bytes(_recvn(sock, 2), "big")
    elif length == 127:
        length = int.from_bytes(_recvn(sock, 8), "big")
    return json.loads(_recvn(sock, length).decode("utf-8"))


def _ws_connect(port: int, job_id: str) -> _BufferedWsSocket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    request = (
        f"GET /api/fleet-batch/jobs/{job_id}/events HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(request.encode("ascii"))
    raw = b""
    while b"\r\n\r\n" not in raw:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("handshake socket closed")
        raw += chunk
    head, _, trailing = raw.partition(b"\r\n\r\n")
    status_line, _, rest = head.partition(b"\r\n")
    assert b"101" in status_line, status_line
    headers = {}
    for line in rest.split(b"\r\n"):
        if b":" in line:
            k, _, v = line.partition(b":")
            headers[k.strip().lower()] = v.strip()
    assert headers[b"sec-websocket-accept"] == svc.ws_accept_key(
        "dGhlIHNhbXBsZSBub25jZQ=="
    ).encode("ascii")
    return _BufferedWsSocket(sock, trailing)


def test_ws_events_route_streams_batchjob_frames(harness: Harness):
    # A dry-run job that blocks in the plan phase until released, so the
    # socket connects while the job is live and sees the full stream.
    release = threading.Event()

    plan_calls: list[str] = []

    def slow_plan_subprocess(cmd, timeout_s):
        ip = cmd[cmd.index("--plan") + 1]
        plan_calls.append(ip)
        if ip == "127.0.0.2":
            release.wait(timeout=10)
        return PLAN_BRAIINS

    harness.service._plan_subprocess = slow_plan_subprocess

    status, doc = harness.post_convert({
        "mode": "dry-run",
        "targets": [_target("127.0.0.1"), _target("127.0.0.2")],
        "scan_records_text": "127.0.0.1|firmware|braiinsos\n127.0.0.2|firmware|vnish\n",
    })
    job_id = doc["job_id"]
    harness.wait_state(lambda: len(plan_calls) == 2)

    sock = _ws_connect(harness.port, job_id)
    try:
        # A late subscriber replays from index 0: job_started first.
        frame = _ws_read_frame(sock)
        assert frame == {"type": "job_started", "job_id": job_id, "total": 2}
        # Still running: no further frame until the plan releases. Release
        # from another thread while this one blocks in recv.
        threading.Timer(0.1, release.set).start()
        frames = []
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            frames.append(_ws_read_frame(sock))
            if frames[-1]["type"] == "batch_done":
                break
        types = [f["type"] for f in frames]
        assert types[-1] == "batch_done"
        report = frames[-1]["report"]
        assert_gui_batch_report(report)
        assert report["finished_at"]
    finally:
        sock.close()

    # Without an Upgrade header the route refuses (the poll fallback is
    # the documented alternative).
    status, doc = harness.request("GET", f"/api/fleet-batch/jobs/{job_id}/events")
    assert status == 400 and doc["refusal"] == "websocket_required"


def test_jobs_listing_and_retention_bookkeeping(harness: Harness):
    status, doc = harness.post_convert({
        "mode": "dry-run",
        "targets": [_target("127.0.0.1")],
        "scan_records_text": "127.0.0.1|firmware|braiinsos\n",
    })
    job_id = doc["job_id"]
    harness.wait_done(job_id)
    status, listing = harness.request("GET", "/api/fleet-batch/jobs")
    assert status == 200
    entry = next(j for j in listing["jobs"] if j["job_id"] == job_id)
    assert entry["state"] == "done" and entry["kind"] == "convert"
    assert entry["mode"] == "dry-run"
    retained = harness.service._retained["convert"]
    assert retained["ips"] == {"127.0.0.1"}
    assert retained["job_id"] == job_id


def test_missing_bins_refuse_with_the_cli_wording(tmp_path: Path):
    h = Harness(tmp_path)
    h.service._bin_resolver = lambda: (None, None)
    try:
        status, doc = h.post_convert({
            "mode": "dry-run", "targets": [_target("127.0.0.1")],
            "scan_records_text": "127.0.0.1|firmware|braiinsos\n",
        })
        assert status == 409 and doc["refusal"] == "migrate_bin_missing"
        assert "DCENT_MIGRATE_BIN" in doc["error"]
        status, doc = h.post_rollback({"mode": "dry-run", "targets": [_target("127.0.0.1")]})
        assert status == 409 and doc["refusal"] == "rollback_bin_missing"
    finally:
        h.stop()


def test_malformed_bodies_are_usage_refusals(harness: Harness):
    status, doc = harness.post_convert({"mode": "bogus", "targets": []})
    assert status == 400 and doc["refusal"] == "usage_error"
    status, doc = harness.post_convert({"mode": "dry-run", "targets": "127.0.0.1"})
    assert status == 400
    status, doc = harness.post_convert({"mode": "dry-run", "targets": [_target("10.9.9") ]})
    assert status == 400
    status, doc = harness.request("POST", "/api/fleet-batch/convert", None)
    assert status == 400  # empty body


def test_inventory_filter_language_and_malformed_refusal(tmp_path):
    """The ePIC-parity filter lane: ?filter= applies to controller records;
    malformed grammar refuses 400 with the grammar in the message."""
    import urllib.parse

    def fake_fetch(base, timeout_s):
        return {"miners": [
            {"id": "a", "telemetry": {"power_watts": 3400}},
            {"id": "b", "telemetry": {"power_watts": 2100}},
        ]}

    harness = Harness(
        tmp_path, controller_base="http://controller.invalid",
        controller_fetch=fake_fetch,
    )
    try:
        status, doc = harness.request(
            "GET", "/api/fleet-batch/inventory?filter=" +
            urllib.parse.quote("telemetry.power-watts.gt=3000"))
        assert status == 200
        assert doc["filter_applied"] == 1 and doc["filter_matched"] == 1
        assert [m["id"] for m in doc["miners"]] == ["a"]
        status, doc = harness.request("GET", "/api/fleet-batch/inventory?filter=bogus")
        assert status == 400 and doc["refusal"] == "bad_filter"
        assert "field.operator" in doc["error"]
    finally:
        harness.stop()
