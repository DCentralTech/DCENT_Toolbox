"""Observe the actual Zynq S82 safety command in a private filesystem model."""
from pathlib import Path
import subprocess

import pytest


BOARD_ROOT = Path(__file__).resolve().parents[2] / "dcentos/br2_external_dcentos/board"
POWER_CUT_HELPER = BOARD_ROOT / "common/rootfs-overlay/usr/libexec/dcentos/dcentrald-am2-power-cut.sh"


def _launcher_mode(board: str) -> str:
    script = BOARD_ROOT / "zynq" / board / "rootfs-overlay/etc/init.d/S82dcentrald"
    source = script.read_text()
    if "dcent_am2_prepare_cut" in source and POWER_CUT_HELPER.is_file():
        return "wp15"
    if "--am2-cut-polarity" in source:
        return "b2-polarity"
    return "legacy"


def run_safety(
    tmp_path,
    *,
    board="am2-s19pro",
    board_target="am2-unscoped",
    query="unknown",
    query_rc=1,
    cut_rc=1,
    raw="0",
    inverted="0",
    direction="out",
    omit_cut=False,
):
    gpio = tmp_path / "sys/class/gpio/gpio907"
    gpio.mkdir(parents=True)
    (gpio / "direction").write_text(direction)
    (gpio / "value").write_text(raw)
    (gpio / "active_low").write_text(inverted)
    script = BOARD_ROOT / "zynq" / board / "rootfs-overlay/etc/init.d/S82dcentrald"
    # Redirect absolute data and sysfs reads, keeping the actual script's
    # control flow. External daemons and custodian processes are observers.
    source = script.read_text()
    if POWER_CUT_HELPER.is_file():
        source = source.replace(
            "/usr/libexec/dcentos/dcentrald-am2-power-cut.sh",
            str(POWER_CUT_HELPER),
        )
    for prefix in ("/data/", "/sys/", "/etc/"):
        source = source.replace(prefix, str(tmp_path) + prefix)
    if board == "am2-s19jpro":
        # This overlay has no launcher test-mode switch. Substitute only its
        # storage paths and dependencies, leaving all conditional logic intact.
        private_etc = tmp_path / "etc/dcentos"
        private_etc.mkdir(parents=True)
        (private_etc / "platform").write_text("zynq-bm3-am2")
        (private_etc / "board_target").write_text("am2-s19j" if board_target == "am2-unscoped" else board_target)
        source = source.replace("/usr/local/bin/dcentrald", str(tmp_path / "daemon"))
        for dependency in ("process-identity", "fan-custody"):
            source = source.replace(
                "/usr/libexec/dcentos/dcentrald-" + dependency + ".sh",
                str(tmp_path / "helpers"),
            )
        source = source.replace("/tmp/dcentrald.log", str(tmp_path / "LOGFILE"))
        source = source.replace("/var/run/", str(tmp_path) + "/")
    if omit_cut:
        wp15_line = '"$DAEMON" --safe-off >> "$LOGFILE" 2>&1 || cut_rc=$?'
        legacy_line = 'if ! "$DAEMON" --safe-off >> "$LOGFILE" 2>&1; then'
        if wp15_line in source:
            assert source.count(wp15_line) == 1
            source = source.replace(wp15_line, "cut_rc=0")
        else:
            assert source.count(legacy_line) == 1
            source = source.replace(legacy_line, "if false; then")
    launcher = tmp_path / "S82"
    launcher.write_text(source)
    mode = _launcher_mode(board)
    wp15_reply = {"active-low": "1", "active-high": "0", "active-low extra": "1 extra"}.get(query, query)
    daemon = tmp_path / "daemon"
    daemon.write_text(
        """#!/bin/sh
if [ "$1" = --am2-pwr-control-off-level ] || [ "$1" = --am2-cut-polarity ]; then
    echo query >> "$EVENT_LOG"
    echo query >> "$QUERY_LOG"
    printf '%s\\n' "$QUERY_RESULT"
    exit "$QUERY_RC"
fi
echo "$1" >> "$EVENT_LOG"
echo "$1" >> "$TRACE"
exit "$CUT_RC"
"""
    )
    daemon.chmod(0o755)
    helper = tmp_path / "helpers"
    helper.write_text(
        """
dcent_fan_lock_acquire() { return 0; }
dcent_fan_lock_release() { return 0; }
dcent_dcentrald_may_execute() { return 1; }
dcent_fan_custodian_start_locked() { echo "fan $2" >> "$EVENT_LOG"; printf "fan %s\\n" "$2" >> "$TRACE"; }
"""
    )
    trace = tmp_path / "actions"
    env = {
        "PATH": "/usr/bin:/bin",
        "TRACE": str(trace),
        "DCENT_TEST_ONLY_ZYNQ_LAUNCHER": "1",
        "DCENT_TEST_PLATFORM": "zynq-bm3-am2",
        "DCENT_TEST_BOARD_TARGET": board_target,
        "DCENT_TEST_DAEMON": str(daemon),
        "DCENT_TEST_START_STOP_DAEMON": "/bin/false",
        "DCENT_TEST_PROCESS_IDENTITY_HELPER": str(helper),
        "DCENT_TEST_FAN_CUSTODY_HELPER": str(helper),
    }
    env.update(
        EVENT_LOG=str(tmp_path / "ordered"),
        QUERY_LOG=str(tmp_path / "queries"),
        QUERY_RESULT=wp15_reply if mode == "wp15" else query,
        QUERY_RC=str(query_rc),
        CUT_RC=str(cut_rc),
    )
    for key in ("LOGFILE", "PIDFILE", "CHILD_PIDFILE", "EXPECTFILE", "FANHOLD_PIDFILE", "FANHOLD_READYFILE"):
        env["DCENT_TEST_" + key] = str(tmp_path / key)
    proc = subprocess.run(["/bin/sh", str(launcher), "safety"], env=env, capture_output=True, timeout=10)
    return proc, trace


def test_unknown_declaration_attempts_cut_at_pwm30(tmp_path):
    board = "am2-s19pro" if _launcher_mode("am2-s19pro") != "legacy" else "am2-s17pro"
    proc, trace = run_safety(tmp_path, board=board)
    assert proc.returncode == 1
    lines = trace.read_text().splitlines()
    if _launcher_mode(board) != "legacy":
        assert lines == ["--safe-off", "fan 30"]
        assert (tmp_path / "queries").read_text().splitlines() == ["query"]
    else:
        assert lines == ["fan 30"]


@pytest.mark.parametrize("board,stamp", [
    ("am2-s17pro", "am2-s17p"),
    ("am2-s17plus", "am2-s17plus"),
    ("am2-t17", "am2-t17"),
    ("am2-t17plus", "am2-t17plus"),
    ("am2-s19pro", "am2-s19pro"),
    ("am2-s19jpro", "am2-s19j"),
])
def test_all_zynq_s82_fail_closed_at_pwm30_when_safe_off_fails(board, stamp, tmp_path):
    proc, trace = run_safety(tmp_path, board=board, board_target=stamp, cut_rc=1, raw="1")
    assert proc.returncode == 1
    lines = trace.read_text().splitlines()
    if _launcher_mode(board) != "legacy" or board != "am2-s19jpro":
        assert lines == ["--safe-off", "fan 30"]
    else:
        assert lines == ["fan 30"]


@pytest.mark.parametrize("query,query_rc,cut_rc,raw,inverted,rc,pwm", [
    ("active-low", 0, 0, "1", "0", 0, 10),
    ("active-high", 0, 0, "0", "0", 0, 10),
    ("active-low", 0, 0, "0", "0", 1, 30),
    ("active-low", 0, 0, "1", "1", 1, 30),
    ("active-low", 0, 1, "1", "0", 1, 30),
    ("active-low", 1, 0, "1", "0", 1, 30),
    ("active-low extra", 0, 0, "1", "0", 1, 30),
])
def test_query_cut_raw_readback_and_fan_custody(tmp_path, query, query_rc, cut_rc, raw, inverted, rc, pwm):
    board = "am2-s19pro" if _launcher_mode("am2-s19pro") != "legacy" else "am2-s17pro"
    if _launcher_mode(board) == "legacy":
        pytest.skip("S82 power-cut query helper requires WP-15 integration")
    proc, trace = run_safety(
        tmp_path,
        board=board,
        query=query,
        query_rc=query_rc,
        cut_rc=cut_rc,
        raw=raw,
        inverted=inverted,
    )
    assert (tmp_path / "queries").read_text().splitlines() == ["query"]
    assert proc.returncode == rc
    assert trace.read_text().splitlines() == ["--safe-off", f"fan {pwm}"]


@pytest.mark.parametrize("board", ["am2-s17pro", "am2-s17plus", "am2-t17", "am2-t17plus", "am2-s19jpro"])
@pytest.mark.parametrize("success", [False, True])
def test_sibling_s82_cut_attempt_and_raw_off(board, success, tmp_path):
    if _launcher_mode(board) == "legacy":
        pytest.skip(f"{board} S82 power-cut query helper requires WP-15 integration")
    proc, trace = run_safety(
        tmp_path,
        board=board,
        query="active-low",
        query_rc=0 if success else 1,
        cut_rc=0 if success else 1,
        raw="1",
    )
    assert (tmp_path / "queries").read_text().splitlines() == ["query"]
    assert trace.read_text().splitlines() == ["--safe-off", "fan 10" if success else "fan 30"]
    assert proc.returncode == (0 if success else 1)


def test_removed_cut_mutant_is_detected_by_command_observer(tmp_path):
    board = "am2-s19pro" if _launcher_mode("am2-s19pro") != "legacy" else "am2-s17pro"
    if _launcher_mode(board) == "legacy":
        pytest.skip("S82 power-cut query helper requires WP-15 integration")
    proc, trace = run_safety(tmp_path, board=board, query="active-low", query_rc=0, raw="1", omit_cut=True)
    assert proc.returncode == 0
    assert trace.read_text().splitlines() == ["fan 10"]
    assert "--safe-off" not in trace.read_text().splitlines()


def test_matching_floating_input_with_successful_cut_cannot_lower_fans(tmp_path):
    board = "am2-s19pro" if _launcher_mode("am2-s19pro") != "legacy" else "am2-s17pro"
    if _launcher_mode(board) == "legacy":
        pytest.skip("S82 power-cut query helper requires WP-15 integration")
    proc, trace = run_safety(tmp_path, board=board, query="active-low", query_rc=0, cut_rc=0, raw="1", direction="in")
    assert proc.returncode != 0
    assert trace.read_text().splitlines() == ["--safe-off", "fan 30"]


@pytest.mark.parametrize("overlay,stamp", [
    ("am2-s17pro", "am2-s17p"),
    ("am2-s17plus", "am2-s17plus"),
    ("am2-t17", "am2-t17"),
    ("am2-t17plus", "am2-t17plus"),
    ("am2-s19pro", "am2-s19pro"),
    ("am2-s19jpro", "am2-s19j"),
])
@pytest.mark.parametrize("case,query_rc,cut_rc,raw,direction,inverted", [
    ("verified-off", 0, 0, "1", "out", "0"),
    ("query-failure", 1, 0, "1", "out", "0"),
    ("cut-failure", 0, 1, "1", "out", "0"),
    ("energized-readback", 0, 0, "0", "out", "0"),
    ("input-high", 0, 0, "1", "in", "0"),
    ("inverted-readback", 0, 0, "1", "out", "1"),
])
def test_stamped_launcher_cut_precedes_fan(
    tmp_path, overlay, stamp, case, query_rc, cut_rc, raw, direction, inverted
):
    if _launcher_mode(overlay) == "legacy":
        pytest.skip(f"{overlay} S82 remains operator-held or pre-WP-15 without query helper")
    proc, _ = run_safety(
        tmp_path,
        board=overlay,
        board_target=stamp,
        query="active-low",
        query_rc=query_rc,
        cut_rc=cut_rc,
        raw=raw,
        direction=direction,
        inverted=inverted,
    )
    observed = (tmp_path / "ordered").read_text().splitlines()
    print(f"S82 {stamp} {case} rc={proc.returncode} ordered={observed!r}")
    expected_fan = "fan 10" if case == "verified-off" else "fan 30"
    assert observed == ["query", "--safe-off", expected_fan]
    assert proc.returncode == (0 if case == "verified-off" else 1)
