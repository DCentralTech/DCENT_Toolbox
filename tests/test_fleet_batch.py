# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-17 fleet-gui lane: batch fleet conversion core + CLI arg matrix.

Every test is pure/offline: no network, no root, no subprocess (the CLI
tests monkeypatch :func:`resolve_migrate_bin` and the runner seams).
The twin-farm end-to-end proof lives separately in
internal development notes.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import fleet as cli_fleet
from dcent_toolbox.core import fleet_batch as fb


# ---------------------------------------------------------------------------
# Fixtures: real dcent-migrate plan renders (pinned shapes, not mocks of
# our own parser — the plan text format is the tool's contract)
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

ROUTE stock-upgrade     | state: NONE (applies to stock-UI devices; this device runs 'braiinsos')
                        | maturity: none

ROUTE sd-handoff        | state: AVAILABLE via dcent-flash (matrix external_media_mode=sd)
                        | maturity: experimental (matrix external_media_maturity=lab_only, authorization=public_beta)

CONFIG PRESERVATION (applies to every route above):
  pools/wallets   : NOT auto-migrated by dcent-migrate v1 -- record them BEFORE converting;
"""

PLAN_VNISH = """\
DCENT_OS conversion plan
  device firmware class : vnish (shell: documented)
  board target          : unknown (no unique model->board mapping; pass --board)

ROUTE ssh-push          | state: PENDING (not admitted yet)
                        | maturity: pending (no proven DCENT install journey from this firmware)
"""

PLAN_STOCK = """\
DCENT_OS conversion plan
  device firmware class : stock-bitmain (shell: restricted)
  board target          : unknown (no unique model->board mapping; pass --board)

ROUTE ssh-push          | state: REFUSED (firmware 'stock-bitmain' not admitted)
                        | maturity: refused

ROUTE stock-upgrade     | state: PENDING (parallel stock-upgrade-re lane -- the stock-UI upgrade-wrapper capsule)
"""

# Wave-18 census-refresh: plan renders for models newly recognizable through
# the extended dcent-migrate needle table (verbatim tool output against the
# REAL install matrix, 2026-10-16). The batch plan matrix gains board-
# targeted rows for these devices; the maturity words stay matrix-honest
# (recognition, not admission).
PLAN_VNISH_S19HYDRO = """\
DCENT_OS conversion plan
  device firmware class : vnish (shell: root)
  detected model needle : s19 hydro
  board target          : am2-s19-hydro (install matrix row present)

ROUTE ssh-push          | state: AVAILABLE (executed by 'dcent-migrate --convert')
                        | maturity: pending (matrix update_maturity=not_implemented, install_authorization=denied)
                        | semantics: /tmp-staged reversible install; persistent_update_allowed=0 per matrix
                        | note: /tmp-staged journey proven from a VNish-class twin (2026-10-15, internal development notes); live-pending

ROUTE stock-upgrade     | state: NONE (applies to stock-UI devices; this device runs 'vnish')
                        | maturity: none
"""

PLAN_VNISH_U3S19XPH = """\
DCENT_OS conversion plan
  device firmware class : vnish (shell: root)
  detected model needle : u3s19xp
  board target          : cv1835-u3s19xph (install matrix row present)

ROUTE ssh-push          | state: AVAILABLE (executed by 'dcent-migrate --convert')
                        | maturity: pending (matrix update_maturity=not_implemented, install_authorization=denied)
                        | semantics: /tmp-staged reversible install; persistent_update_allowed=0 per matrix
                        | note: /tmp-staged journey proven from a VNish-class twin (2026-10-15, internal development notes); live-pending
"""

PLAN_UNREACHABLE = """\
ROUTE none            | state: UNREACHABLE | maturity: unknown
  no passive identifiers observed at 127.0.0.9 (wrong ports? device offline?) -- try --scan first
"""

# Wave-19: dcent-migrate prints SEVEN convert stages since the wave-17
# config-capture rail landed (preflight, config capture, staging, verify,
# install, readback, teardown) — these fixtures mirror the tool's real
# header() renders (found drifting by the wave-18 luxos lane note).
CONVERT_LOG_OK = """\
[INFO] artifact verified on host: capsule.tar.gz sha256=aa
=== Device preflight (1/7) ===
  MIGRATE-OK
=== Config capture (2/7) ===
[INFO] captured: /config/luxminer.conf.d/groups.toml sha256=deadbeef...
=== Staging to device /tmp (3/7) ===
[INFO] staged: capsule.tar.gz + sidecar -> /tmp/dcent-migrate-stage.42
=== Device-side verify (4/7) ===
=== Install (5/7) -- the capsule's own install.sh (no raw writes from this tool) ===
=== Readback verification (6/7) ===
[INFO] readback OK: /tmp/dcent-installed/dcentrald (deadbeef...)
=== Teardown (7/7) ===
[INFO] CONVERSION COMPLETE (ssh-push route)
"""

CONVERT_LOG_READBACK_FAIL = """\
=== Device preflight (1/7) ===
=== Config capture (2/7) ===
=== Staging to device /tmp (3/7) ===
=== Device-side verify (4/7) ===
=== Install (5/7) -- the capsule's own install.sh (no raw writes from this tool) ===
=== Readback verification (6/7) ===
[REFUSE] readback mismatch for /tmp/dcent-installed/dcentrald
"""


# ---------------------------------------------------------------------------
# Target parsing
# ---------------------------------------------------------------------------


def test_parse_targets_comma_list():
    targets = fb.parse_targets("127.0.0.1, 127.0.0.2,127.0.0.3")
    assert [t.ip for t in targets] == ["127.0.0.1", "127.0.0.2", "127.0.0.3"]
    assert all(t.ssh_port == 22 and t.http_port == 80 for t in targets)


def test_parse_targets_csv_file_with_header_and_columns(tmp_path: Path):
    csv = tmp_path / "targets.csv"
    csv.write_text(
        "ip,ssh_port,http_port,firmware_class,board,label,artifact\n"
        "127.0.0.1,2222,8080,braiinsos,am2-s19j,lab-1,\n"
        "127.0.0.2,2223,8081,,am2-s19j,lab-2,/caps/bad.tar.gz\n"
        "# comment line\n"
        "\n"
    )
    targets = fb.parse_targets(str(csv))
    assert len(targets) == 2
    t1, t2 = targets
    assert (t1.ssh_port, t1.http_port, t1.firmware_class, t1.label) == (
        2222, 8080, "braiinsos", "lab-1",
    )
    assert t2.artifact == "/caps/bad.tar.gz"
    assert t2.firmware_class == ""


def test_parse_targets_rejects_bad_ip_and_ports(tmp_path: Path):
    with pytest.raises(ValueError):
        fb.parse_targets("not-an-ip")
    csv = tmp_path / "t.csv"
    csv.write_text("ip\n127.0.0.1,notaport\n")
    with pytest.raises(ValueError):
        fb.parse_targets(str(csv))


def test_parse_targets_empty():
    assert fb.parse_targets("") == []
    assert fb.parse_targets("   ") == []


def test_dedupe_targets_first_wins():
    a = fb.BatchTarget(ip="127.0.0.1", label="first")
    b = fb.BatchTarget(ip="127.0.0.1", label="second")
    c = fb.BatchTarget(ip="127.0.0.2")
    out = fb.dedupe_targets([a, b, c])
    assert len(out) == 2
    assert out[0].label == "first"
    assert out[1].ip == "127.0.0.2"


# ---------------------------------------------------------------------------
# Scan records
# ---------------------------------------------------------------------------


def test_load_scan_records(tmp_path: Path):
    rec = tmp_path / "records.txt"
    rec.write_text(
        "127.0.0.1|http_title|Braiins OS+ 24.03\n"
        "127.0.0.1|ssh_banner|SSH-2.0-dropbear_2020.81\n"
        "127.0.0.2|http_title|Antminer S19j Pro\n"
        "garbage-line-without-pipes\n"
    )
    loaded = fb.load_scan_records(rec)
    assert loaded["127.0.0.1"]["http_title"] == "Braiins OS+ 24.03"
    assert loaded["127.0.0.2"]["http_title"] == "Antminer S19j Pro"
    assert "garbage" not in str(loaded)
    assert fb.load_scan_records(tmp_path / "missing.txt") == {}


# ---------------------------------------------------------------------------
# Plan-matrix parsing (pure)
# ---------------------------------------------------------------------------


def test_parse_plan_text_braiins_available():
    row = fb.parse_plan_text("127.0.0.1", PLAN_BRAIINS)
    assert row.firmware_class == "braiinsos"
    assert row.shell_class == "root"
    assert row.board == "am2-s19j"
    assert row.board_state == "present"
    assert row.ssh_push_state == "AVAILABLE"
    assert row.ssh_push_maturity == "proven"
    assert row.sd_handoff_state == "AVAILABLE"
    assert row.sd_handoff_maturity == "experimental"
    assert fb.route_state(row) == "convert"


def test_parse_plan_text_vnish_pending_and_stock_refused():
    vn = fb.parse_plan_text("127.0.0.6", PLAN_VNISH)
    assert vn.firmware_class == "vnish"
    assert vn.ssh_push_state == "PENDING"
    assert fb.route_state(vn) == "pending"
    st = fb.parse_plan_text("127.0.0.7", PLAN_STOCK)
    assert st.firmware_class == "stock-bitmain"
    assert st.shell_class == "restricted"
    assert st.ssh_push_state == "REFUSED"
    assert st.board_state == "unknown"
    assert st.stock_upgrade_state == "PENDING"
    assert fb.route_state(st) == "refused"


def test_parse_plan_text_unreachable_and_malformed():
    row = fb.parse_plan_text("127.0.0.9", PLAN_UNREACHABLE)
    assert row.unreachable is True
    assert fb.route_state(row) == "unreachable"
    # Malformed text never fabricates a green state.
    bad = fb.parse_plan_text("1.2.3.4", "complete garbage\nno routes here")
    assert bad.ssh_push_state == "unknown"
    assert bad.firmware_class == "unknown"
    assert fb.route_state(bad) == "unknown"


def test_build_plan_matrix_provider_failure_is_unreachable():
    calls = []

    def provider(target):
        calls.append(target.ip)
        if target.ip == "127.0.0.2":
            raise RuntimeError("plan subprocess exploded")
        return PLAN_BRAIINS

    rows = fb.build_plan_matrix(
        [fb.BatchTarget("127.0.0.1"), fb.BatchTarget("127.0.0.2")], provider
    )
    assert calls == ["127.0.0.1", "127.0.0.2"]
    assert rows[0].ssh_push_state == "AVAILABLE"
    assert rows[1].unreachable is True


# ---------------------------------------------------------------------------
# Wave-18 census-refresh: the batch plan matrix follows the extended needle
# table (board-targeted rows for competitor x model gaps that ride existing
# board classes) — while keeping the recognition-vs-admission honesty law.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "plan,board,maturity",
    [
        (PLAN_VNISH_S19HYDRO, "am2-s19-hydro", "pending"),
        (PLAN_VNISH_U3S19XPH, "cv1835-u3s19xph", "pending"),
    ],
)
def test_plan_matrix_parses_wave18_needle_board_rows(plan, board, maturity):
    row = fb.parse_plan_text("127.0.0.20", plan)
    assert row.firmware_class == "vnish"
    assert row.shell_class == "root"
    assert row.board == board
    assert row.board_state == "present"
    assert row.ssh_push_state == "AVAILABLE"
    assert row.ssh_push_maturity == maturity
    # The batch layer's one-word state is route-level (admitted class);
    # the matrix-honest maturity rides along in the row + report.
    assert fb.route_state(row) == "convert"


def test_wave18_needle_rows_do_not_fabricate_maturity():
    """Recognition is not admission: a newly-recognizable model whose matrix
    row is not_implemented/denied must parse with pending/refused maturity,
    never proven/experimental."""
    for plan in (PLAN_VNISH_S19HYDRO, PLAN_VNISH_U3S19XPH):
        row = fb.parse_plan_text("127.0.0.21", plan)
        assert row.ssh_push_maturity in {"pending", "refused", "unknown"}
        assert row.ssh_push_maturity != "proven"


# ---------------------------------------------------------------------------
# Verdict mapping + stage parsing
# ---------------------------------------------------------------------------


def test_verdict_and_readback_mapping():
    assert fb.verdict_for_exit_code(0) == "converted"
    assert fb.verdict_for_exit_code(27) == "readback_mismatch"
    assert fb.verdict_for_exit_code(28) == "route_refused"
    assert fb.verdict_for_exit_code(24) == "ssh_failed"
    assert fb.verdict_for_exit_code(None) == "timeout"
    assert fb.verdict_for_exit_code(99) == "exit_99"
    assert fb.readback_verdict_for("converted") == fb.READBACK_VERIFIED
    assert fb.readback_verdict_for("readback_mismatch") == fb.READBACK_MISMATCH
    assert fb.readback_verdict_for("route_refused") == fb.READBACK_NOT_REACHED
    assert fb.readback_verdict_for("timeout") == fb.READBACK_NOT_REACHED


def test_parse_stage_reached():
    assert fb.parse_stage_reached(CONVERT_LOG_OK) == "Teardown"
    assert fb.parse_stage_reached(CONVERT_LOG_READBACK_FAIL) == "Readback verification"
    assert fb.parse_stage_reached("") is None
    assert fb.parse_stage_reached("no stages here") is None


def test_stage_regex_is_the_seven_stage_form():
    """Wave-19 drift fix: the tool prints SEVEN stages since wave 17 (the
    config-capture rail is stage 2). The regex must match the real renders,
    and the middle stage of a full log must be the capture stage."""
    # The furthest stage of a failing log lands on the honest failure point
    # (readback), and the capture stage is recognized mid-log.
    assert fb.parse_stage_reached(
        "=== Device preflight (1/7) ===\n=== Config capture (2/7) ===\n"
    ) == "Config capture"
    # A wave-16-era six-stage render no longer matches — the tool has not
    # printed that shape for two waves; a silent /6 fallback would hide
    # future stage-machine changes (verdicts never depend on this field).
    assert fb.parse_stage_reached("=== Teardown (6/6) ===") is None
    # The single-digit stage index of the 7-stage form parses from 1..7.
    for n, name in enumerate(
        ("Device preflight", "Config capture", "Staging to device /tmp",
         "Device-side verify", "Install", "Readback verification", "Teardown"),
        start=1,
    ):
        assert fb.parse_stage_reached(f"=== {name} ({n}/7) ===") == name


def test_stage_parse_survives_the_real_ansi_wrapped_output():
    """The tool's header() color-wraps every stage line
    (``\\x1b[1;36m\\x1b[1m=== ... (n/7) ===\\x1b[0m``) and the batch captures
    that raw. The wave-17 line-anchor fix broke live stage parsing exactly
    here (unit fixtures were clean text; the committed farm report was
    parsed by the pre-anchor regex) — found by the wave-19 farm re-run."""
    log = (
        "\x1b[1;36m\x1b[1m=== Device preflight (1/7) ===\x1b[0m\n"
        "\x1b[1;32m[INFO]\x1b[0m route admitted: firmware class 'luxos'\n"
        "\x1b[1;36m\x1b[1m=== Config capture (2/7) ===\x1b[0m\n"
        "\x1b[1;36m\x1b[1m=== Readback verification (6/7) ===\x1b[0m\n"
        "\x1b[1;31m[REFUSE]\x1b[0m readback mismatch for /tmp/dcent-installed/dcentrald\n"
    )
    assert fb.parse_stage_reached(log) == "Readback verification"
    # A stage line that carries ONLY the opening color before === is the
    # real shape; ANSI elsewhere (INFO/REFUSE lines) must not disturb it.
    assert fb.parse_stage_reached("\x1b[1;36m\x1b[1m=== Teardown (7/7) ===\x1b[0m") == "Teardown"


# ---------------------------------------------------------------------------
# Wave scheduling
# ---------------------------------------------------------------------------


def test_plan_waves_sizes_and_order():
    targets = [fb.BatchTarget(f"127.0.0.{i}") for i in range(1, 8)]
    waves = fb.plan_waves(targets, 3)
    assert [len(w) for w in waves] == [3, 3, 1]
    assert [t.ip for w in waves for t in w] == [t.ip for t in targets]


def test_plan_waves_rejects_zero_parallel():
    with pytest.raises(ValueError):
        fb.plan_waves([fb.BatchTarget("127.0.0.1")], 0)


def test_plan_waves_empty_targets():
    assert fb.plan_waves([], 4) == []


# ---------------------------------------------------------------------------
# DeviceResult / BatchReport / quarantine semantics / exit codes
# ---------------------------------------------------------------------------


def _result(ip: str, verdict: str, *, executed: bool = True, dry_run: bool = False) -> fb.DeviceResult:
    return fb.DeviceResult(ip=ip, executed=executed, dry_run=dry_run, verdict=verdict)


def test_device_result_quarantine_semantics():
    assert _result("a", "converted").quarantined is False
    assert _result("a", "readback_mismatch").quarantined is True
    assert _result("a", "route_refused").quarantined is True
    # Dry-run rows are NEVER quarantined (nothing was attempted).
    assert _result("a", "dry_run_refused", executed=False, dry_run=True).quarantined is False


def _report(results, *, dry_run=False, aborted=False) -> fb.BatchReport:
    rep = fb.BatchReport(batch_id="test", started_at="t0", dry_run=dry_run, aborted=aborted)
    rep.results = list(results)
    return rep


def test_batch_exit_codes_live():
    assert fb.batch_exit_code(_report([])) == fb.BATCH_EXIT_ALL_FAILED
    assert fb.batch_exit_code(_report([_result("a", "converted")])) == fb.BATCH_EXIT_FULL_SUCCESS
    assert fb.batch_exit_code(_report([
        _result("a", "converted"), _result("b", "readback_mismatch"),
    ])) == fb.BATCH_EXIT_PARTIAL
    assert fb.batch_exit_code(_report([_result("a", "ssh_failed")])) == fb.BATCH_EXIT_ALL_FAILED


def test_batch_exit_codes_dry_run_and_abort():
    planned = _result("a", "dry_run_planned", executed=False, dry_run=True)
    refused = _result("b", "dry_run_refused", executed=False, dry_run=True)
    assert fb.batch_exit_code(_report([planned], dry_run=True)) == fb.BATCH_EXIT_FULL_SUCCESS
    assert fb.batch_exit_code(_report([planned, refused], dry_run=True)) == fb.BATCH_EXIT_PARTIAL
    assert fb.batch_exit_code(_report([refused], dry_run=True)) == fb.BATCH_EXIT_ALL_FAILED
    aborted = _result("c", "aborted_not_started", executed=False)
    assert fb.batch_exit_code(_report([_result("a", "converted"), aborted], aborted=True)) \
        == fb.BATCH_EXIT_ABORTED


def test_report_summary_quarantine_and_json_roundtrip(tmp_path: Path):
    rep = _report([
        _result("127.0.0.1", "converted"),
        _result("127.0.0.4", "readback_mismatch"),
        _result("127.0.0.6", "route_refused"),
        _result("127.0.0.9", "aborted_not_started", executed=False),
    ], aborted=True)
    s = rep.summary()
    assert s["total"] == 4 and s["converted"] == 1 and s["quarantined"] == 2
    assert s["not_started"] == 1 and s["aborted"] is True
    assert [r.ip for r in rep.quarantine] == ["127.0.0.4", "127.0.0.6"]

    doc = rep.to_dict()
    assert doc["quarantine"] == ["127.0.0.4", "127.0.0.6"]
    assert doc["summary"]["exit_code"] == fb.BATCH_EXIT_ABORTED

    table = fb.render_report_table(rep)
    assert "total=4" in table and "converted=1" in table
    assert "QUARANTINE" in table and "127.0.0.4" in table
    assert "mid-journey" in table and "pre-contact" in table

    json_path, txt_path = fb.write_report(rep, tmp_path / "out")
    assert json_path.is_file() and txt_path.is_file()
    assert json.loads(json_path.read_text())["summary"]["total"] == 4


# ---------------------------------------------------------------------------
# run_batch_convert — dry-run law, isolation, abort (injected seams only)
# ---------------------------------------------------------------------------

PLANS = {
    "127.0.0.1": PLAN_BRAIINS,
    "127.0.0.2": PLAN_BRAIINS,
    "127.0.0.3": PLAN_VNISH,
    "127.0.0.4": PLAN_STOCK,
}


def test_dry_run_never_calls_plan_for_uncovered_targets(tmp_path: Path):
    """The DRY-RUN LAW at module level: a target absent from records (and
    without a pinned class) must not even invoke the plan provider — a
    plan subprocess on such a target would make dcent-migrate fall back
    to a LIVE passive probe."""
    records = tmp_path / "records.txt"
    records.write_text(
        "127.0.0.1|http_title|Braiins OS+ 24.03\n"
        "127.0.0.2|http_title|Antminer S19j Pro\n"
    )
    called = []

    def provider(target):
        called.append(target.ip)
        return PLAN_BRAIINS

    report = fb.run_batch_convert(
        [fb.BatchTarget("127.0.0.1"), fb.BatchTarget("127.0.0.9")],
        migrate_bin="/bin/true",
        artifact="",
        dry_run=True,
        records_file=str(records),
        plan_provider=provider,
    )
    assert called == ["127.0.0.1"]  # .9 never probed
    by_ip = {r.ip: r for r in report.results}
    assert by_ip["127.0.0.1"].verdict == fb.VERDICT_DRY_RUN_PLANNED
    assert by_ip["127.0.0.9"].verdict == fb.VERDICT_DRY_RUN_REFUSED
    assert report.quarantine == []
    assert fb.batch_exit_code(report) == fb.BATCH_EXIT_PARTIAL


def test_dry_run_pinned_class_counts_as_classification_input():
    report = fb.run_batch_convert(
        [fb.BatchTarget("127.0.0.5", firmware_class="braiinsos")],
        migrate_bin="/bin/true",
        artifact="",
        dry_run=True,
        plan_provider=lambda t: PLAN_BRAIINS,
    )
    assert report.results[0].verdict == fb.VERDICT_DRY_RUN_PLANNED
    assert fb.batch_exit_code(report) == fb.BATCH_EXIT_FULL_SUCCESS


_EXIT_WORDS = {"ok": 0, "converted": 0, "readback": 27, "refused": 28}


def _fake_runner_factory(outcomes: dict[str, str]):
    """Injected convert runner: maps ip -> exit code word; raises for 'boom'."""

    def runner(target, cmd, timeout_s, plan_row, now):
        outcome = outcomes.get(target.ip, "converted")
        if outcome == "boom":
            raise RuntimeError("runner exploded")
        rc = _EXIT_WORDS[outcome]
        verdict = fb.verdict_for_exit_code(rc)
        return fb.DeviceResult(
            ip=target.ip, executed=True, verdict=verdict,
            exit_code=rc,
            readback=fb.readback_verdict_for(verdict),
        )

    return runner


def test_live_isolation_one_failure_never_aborts_others():
    """THE ISOLATION LAW: 1 readback failure + 1 runner explosion + 2 ok +
    1 refused — every device gets a terminal verdict, nothing skipped."""
    targets = [fb.BatchTarget(f"127.0.0.{i}") for i in (1, 2, 3, 4, 5)]
    report = fb.run_batch_convert(
        targets,
        migrate_bin="/bin/true",
        artifact="/capsule.tar.gz",
        max_parallel=2,
        plan_provider=lambda t: PLANS.get(t.ip, PLAN_BRAIINS),
        convert_runner=_fake_runner_factory(
            {"127.0.0.1": "ok", "127.0.0.2": "readback", "127.0.0.3": "boom",
             "127.0.0.4": "refused", "127.0.0.5": "ok"}
        ),
    )
    by_ip = {r.ip: r for r in report.results}
    assert len(report.results) == 5
    assert by_ip["127.0.0.1"].verdict == "converted"
    assert by_ip["127.0.0.2"].verdict == "readback_mismatch"
    assert by_ip["127.0.0.3"].verdict == "executor_error"
    assert by_ip["127.0.0.4"].verdict == "route_refused"
    assert by_ip["127.0.0.5"].verdict == "converted"  # after the failures
    assert report.summary()["not_started"] == 0
    assert fb.batch_exit_code(report) == fb.BATCH_EXIT_PARTIAL


def test_live_abort_marks_unlaunched_devices():
    targets = [fb.BatchTarget(f"127.0.0.{i}") for i in (1, 2, 3, 4)]
    abort = fb.AbortEvent()
    abort.set()  # SIGINT "arrives" before the first wave completes
    report = fb.run_batch_convert(
        targets,
        migrate_bin="/bin/true",
        artifact="/capsule.tar.gz",
        max_parallel=2,
        abort_event=abort,
        plan_provider=lambda t: PLAN_BRAIINS,
        convert_runner=_fake_runner_factory({}),
    )
    verdicts = [r.verdict for r in report.results]
    assert fb.VERDICT_ABORTED_NOT_STARTED in verdicts
    assert report.aborted is True
    assert fb.batch_exit_code(report) == fb.BATCH_EXIT_ABORTED
    # The abort event was set, so wave 1 may or may not have been launched;
    # every result is terminal either way.
    assert all(
        v in ("converted", fb.VERDICT_ABORTED_NOT_STARTED) for v in verdicts
    )


def test_live_uses_per_target_artifact_override():
    target = fb.BatchTarget("127.0.0.1", artifact="/caps/bad.tar.gz")
    cmd = fb.build_convert_command(target, "/bin/dcent-migrate", "/caps/good.tar.gz", None, "root")
    assert cmd[cmd.index("--artifact") + 1] == "/caps/bad.tar.gz"
    plain = fb.build_convert_command(
        fb.BatchTarget("127.0.0.2"), "/bin/dcent-migrate", "/caps/good.tar.gz", None, "root"
    )
    assert plain[plain.index("--artifact") + 1] == "/caps/good.tar.gz"


def test_convert_command_carries_per_target_ports_and_gates():
    target = fb.BatchTarget("127.0.0.1", ssh_port=2222, http_port=8080, board="am2-s19j")
    cmd = fb.build_convert_command(target, "/bin/dcent-migrate", "/c.tar.gz", "/id/key", "miner")
    assert cmd[cmd.index("--yes") - 1] == "/c.tar.gz" and "--yes" in cmd
    assert cmd[cmd.index("--ssh-port") + 1] == "2222"
    assert cmd[cmd.index("--ports") + 1] == "2222:ssh,8080:http"
    assert cmd[cmd.index("--board") + 1] == "am2-s19j"
    assert cmd[cmd.index("--identity") + 1] == "/id/key"
    assert cmd[cmd.index("--ssh-user") + 1] == "miner"


def test_convert_command_suffixes_roles_on_non_table_ports():
    """Wave-19 fix: the tool's classify probe resolves an unsuffixed port's
    role from its probe-role TABLE; a non-table port (e.g. 18480) defaults
    to the zero-byte ssh read — no HTTP title, class falls to unknown,
    convert refuses 28 (found by the wave-18 luxos inheritance test). The
    batch layer knows which port is which, so it MUST emit ``port:role``
    suffixes — including for ports the table already covers."""
    # Non-table port pair (neither 18481 nor 18480 is in the table).
    twin = fb.BatchTarget("127.0.0.1", ssh_port=18481, http_port=18480)
    cmd = fb.build_convert_command(twin, "/bin/dcent-migrate", "/c.tar.gz", None, "root")
    assert cmd[cmd.index("--ports") + 1] == "18481:ssh,18480:http"
    # Defaults (22/80) are also suffixed explicitly — the batch layer never
    # relies on table coincidence.
    plain = fb.build_convert_command(
        fb.BatchTarget("127.0.0.2"), "/bin/dcent-migrate", "/c.tar.gz", None, "root"
    )
    assert plain[plain.index("--ports") + 1] == "22:ssh,80:http"


def test_plan_command_prefers_records_over_pinning():
    t = fb.BatchTarget("127.0.0.1", firmware_class="braiinsos", board="am2-s19j")
    cmd = fb.build_plan_command(t, "/bin/dcent-migrate", "rec.txt")
    assert "--records" in cmd and "--firmware" not in cmd
    cmd2 = fb.build_plan_command(t, "/bin/dcent-migrate", None)
    assert "--firmware" in cmd2 and "--records" not in cmd2


# ---------------------------------------------------------------------------
# CLI arg matrix (run_convert) — every refusal gate, no network
# ---------------------------------------------------------------------------


def _ns(**overrides) -> argparse.Namespace:
    base = dict(
        plan_targets="127.0.0.1,127.0.0.2",
        dry_run=False,
        max_parallel=2,
        continue_on_error=False,
        records=None,
        artifact=None,
        identity=None,
        ssh_user="root",
        timeout=30,
        output_dir=None,
        yes=False,
        output_format="table",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _capsule(tmp_path: Path) -> Path:
    cap = tmp_path / "capsule.tar.gz"
    cap.write_bytes(b"fake capsule bytes")
    return cap


def test_cli_empty_targets_refused(capsys, monkeypatch):
    monkeypatch.setattr(cli_fleet, "resolve_migrate_bin", lambda: "/bin/dcent-migrate")
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_convert(_ns(plan_targets="   "))
    assert exc.value.code == 2
    assert "No targets" in capsys.readouterr().out


def test_cli_missing_migrate_bin_refused(capsys, monkeypatch):
    monkeypatch.setattr(cli_fleet, "resolve_migrate_bin", lambda: None)
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_convert(_ns())
    assert exc.value.code == 2
    assert "dcent-migrate not found" in capsys.readouterr().out


def test_cli_dry_run_requires_classification_input(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(cli_fleet, "resolve_migrate_bin", lambda: "/bin/dcent-migrate")
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_convert(_ns(dry_run=True))
    assert exc.value.code == 2
    assert "classification input" in capsys.readouterr().out


def test_cli_dry_run_with_records_runs_and_reports(
    capsys, monkeypatch, tmp_path
):
    monkeypatch.setattr(cli_fleet, "resolve_migrate_bin", lambda: "/bin/dcent-migrate")
    records = tmp_path / "rec.txt"
    records.write_text("127.0.0.1|http_title|Braiins OS+ 24.03\n127.0.0.2|http_title|Antminer\n")
    monkeypatch.setattr(
        cli_fleet, "run_batch_convert",
        lambda *a, **k: fb.run_batch_convert(
            a[0] if a else k["targets"], migrate_bin="/bin/true", artifact="",
            dry_run=True, records_file=k["records_file"],
            plan_provider=lambda t: PLAN_BRAIINS,
        ),
    )
    out_dir = tmp_path / "dry-report"
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_convert(_ns(
            dry_run=True, records=str(records), output_dir=str(out_dir),
        ))
    assert exc.value.code == fb.BATCH_EXIT_FULL_SUCCESS
    out = capsys.readouterr().out
    assert "DRY RUN" in out and "dry_run_planned" in out
    assert (out_dir / "batch-report.json").is_file()
    assert (out_dir / "batch-report.txt").is_file()


def test_cli_live_requires_artifact_and_yes(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(cli_fleet, "resolve_migrate_bin", lambda: "/bin/dcent-migrate")
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_convert(_ns(records=str(tmp_path / "r.txt")))
    assert exc.value.code == 2
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_convert(_ns(artifact=str(tmp_path / "missing.tar.gz")))
    assert exc.value.code == 2
    capsys.readouterr()
    cap = _capsule(tmp_path)
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_convert(_ns(artifact=str(cap)))
    assert exc.value.code == 3
    assert "--yes" in capsys.readouterr().out


def test_cli_live_happy_and_partial_exit_codes(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(cli_fleet, "resolve_migrate_bin", lambda: "/bin/dcent-migrate")
    cap = _capsule(tmp_path)

    def fake_convert(*args, **kw):
        targets = args[0] if args else kw["targets"]
        return fb.run_batch_convert(
            targets, migrate_bin="/bin/true", artifact=kw["artifact"],
            dry_run=kw["dry_run"],
            plan_provider=lambda t: PLAN_BRAIINS,
            convert_runner=_fake_runner_factory(
                {targets[0].ip: "readback"}
            ),
        )

    monkeypatch.setattr(cli_fleet, "run_batch_convert", fake_convert)
    out_dir = tmp_path / "live-report"
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_convert(_ns(
            artifact=str(cap), yes=True, output_dir=str(out_dir),
            records=str(tmp_path / "r.txt"),
        ))
    assert exc.value.code == fb.BATCH_EXIT_PARTIAL
    out = capsys.readouterr().out
    assert "QUARANTINE" in out and "readback_mismatch" in out
    doc = json.loads((out_dir / "batch-report.json").read_text())
    assert doc["summary"]["quarantined"] == 1


def test_cli_continue_on_error_is_acknowledged_default(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(cli_fleet, "resolve_migrate_bin", lambda: "/bin/dcent-migrate")
    cap = _capsule(tmp_path)
    monkeypatch.setattr(
        cli_fleet, "run_batch_convert",
        lambda *args, **kw: fb.run_batch_convert(
            args[0] if args else kw["targets"],
            migrate_bin="/bin/true", artifact=kw["artifact"],
            dry_run=False, plan_provider=lambda t: PLAN_BRAIINS,
            convert_runner=_fake_runner_factory({}),
        ),
    )
    with pytest.raises(SystemExit) as exc:
        cli_fleet.run_convert(_ns(
            artifact=str(cap), yes=True, continue_on_error=True,
            output_dir=str(tmp_path / "o"),
        ))
    assert exc.value.code == fb.BATCH_EXIT_FULL_SUCCESS
    assert "acknowledged" in capsys.readouterr().out
