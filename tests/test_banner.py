"""Tests for the DCENTRAL glow banner + boot-sequence animation.

The banner module is intentionally chatty for interactive use; these
tests make sure all the silencing paths work and that the renderables
don't blow up.
"""

from __future__ import annotations

import argparse
import io
import os
import subprocess
import sys
import time

import pytest
from rich.console import Console

from dcent_toolbox.cli import banner


# ----------------------------------------------------------------------
# Fixtures
# ----------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_banner_state():
    """Banner uses a module-level _shown flag — reset between cases."""
    banner._reset_for_tests()
    yield
    banner._reset_for_tests()


@pytest.fixture
def fake_tty_stdout():
    """A stream whose .isatty() returns True, so the tty gate passes."""
    class _TTY(io.StringIO):
        def isatty(self) -> bool:  # noqa: D401
            return True

    return _TTY()


def _ns(**kwargs) -> argparse.Namespace:
    defaults = {"quiet": False, "output_format": "table", "command": "scan"}
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


# ----------------------------------------------------------------------
# Pytest-detection short-circuit
# ----------------------------------------------------------------------
#
# The "pytest" in sys.modules check makes should_show_vibes() always False
# in this test process. That's by design (per the task spec). The tests
# below use the explicit `under_pytest` knob built into the contract:
# they verify behavior by passing a custom env mapping that fakes a
# non-pytest run via a monkeypatched sys.modules.

@pytest.fixture
def no_pytest_marker(monkeypatch):
    """Temporarily hide pytest from sys.modules so the suppression check
    falls through to the real flag-by-flag logic."""
    saved = sys.modules.pop("pytest", None)
    yield
    if saved is not None:
        sys.modules["pytest"] = saved


# ----------------------------------------------------------------------
# should_show_vibes
# ----------------------------------------------------------------------

def test_should_show_vibes_under_pytest_always_false(fake_tty_stdout):
    """While pytest is in sys.modules, banner stays quiet — always."""
    assert banner.should_show_vibes(_ns(), env={}, stdout=fake_tty_stdout) is False


class TestShouldShowVibes:
    """Suppression matrix — pytest hidden from sys.modules."""

    def test_default_interactive_returns_true(self, no_pytest_marker, fake_tty_stdout):
        assert banner.should_show_vibes(_ns(), env={}, stdout=fake_tty_stdout) is True

    def test_quiet_flag_suppresses(self, no_pytest_marker, fake_tty_stdout):
        assert banner.should_show_vibes(_ns(quiet=True), env={}, stdout=fake_tty_stdout) is False

    def test_json_format_suppresses(self, no_pytest_marker, fake_tty_stdout):
        ns = _ns(output_format="json")
        assert banner.should_show_vibes(ns, env={}, stdout=fake_tty_stdout) is False

    def test_csv_format_suppresses(self, no_pytest_marker, fake_tty_stdout):
        ns = _ns(output_format="csv")
        assert banner.should_show_vibes(ns, env={}, stdout=fake_tty_stdout) is False

    def test_no_color_env_suppresses(self, no_pytest_marker, fake_tty_stdout):
        env = {"NO_COLOR": "1"}
        assert banner.should_show_vibes(_ns(), env=env, stdout=fake_tty_stdout) is False

    def test_no_color_empty_does_not_suppress(self, no_pytest_marker, fake_tty_stdout):
        # NO_COLOR="" is treated as unset by env.get() truthiness.
        env = {"NO_COLOR": ""}
        assert banner.should_show_vibes(_ns(), env=env, stdout=fake_tty_stdout) is True

    def test_dcent_no_banner_suppresses(self, no_pytest_marker, fake_tty_stdout):
        env = {"DCENT_NO_BANNER": "1"}
        assert banner.should_show_vibes(_ns(), env=env, stdout=fake_tty_stdout) is False

    def test_non_tty_suppresses(self, no_pytest_marker):
        non_tty = io.StringIO()  # default isatty() returns False
        assert banner.should_show_vibes(_ns(), env={}, stdout=non_tty) is False

    def test_args_none_still_requires_tty(self, no_pytest_marker, fake_tty_stdout):
        # No args namespace = pre-parse / help context. As long as the
        # other gates pass it's fine.
        assert banner.should_show_vibes(None, env={}, stdout=fake_tty_stdout) is True

    def test_tui_command_suppresses(self, no_pytest_marker, fake_tty_stdout):
        """`dcent tui` takes over the alt-screen — never show the boot vibes."""
        ns = _ns(command="tui")
        assert banner.should_show_vibes(ns, env={}, stdout=fake_tty_stdout) is False

    # ----------------------------------------------------------------
    # Wave-4 audit MED-3 — suppress banner for stdout-takeover commands.
    # Boot animation leaks into log capture / gets wiped by alt-screen.
    # ----------------------------------------------------------------

    @pytest.mark.parametrize("cmd", [
        "stats", "monitor", "creature", "achievements", "autotune",
    ])
    def test_takeover_commands_suppress_banner(
        self, no_pytest_marker, fake_tty_stdout, cmd,
    ):
        ns = _ns(command=cmd)
        assert banner.should_show_vibes(
            ns, env={}, stdout=fake_tty_stdout
        ) is False, f"{cmd} must suppress banner"

    def test_fleet_status_without_watch_shows_banner(
        self, no_pytest_marker, fake_tty_stdout,
    ):
        ns = _ns(command="fleet", watch=False)
        assert banner.should_show_vibes(
            ns, env={}, stdout=fake_tty_stdout
        ) is True

    def test_fleet_status_with_watch_suppresses_banner(
        self, no_pytest_marker, fake_tty_stdout,
    ):
        ns = _ns(command="fleet", watch=True)
        assert banner.should_show_vibes(
            ns, env={}, stdout=fake_tty_stdout
        ) is False

    def test_ota_update_without_wait_shows_banner(
        self, no_pytest_marker, fake_tty_stdout,
    ):
        ns = _ns(command="ota", wait=False)
        assert banner.should_show_vibes(
            ns, env={}, stdout=fake_tty_stdout
        ) is True

    def test_ota_update_with_wait_suppresses_banner(
        self, no_pytest_marker, fake_tty_stdout,
    ):
        ns = _ns(command="ota", wait=True)
        assert banner.should_show_vibes(
            ns, env={}, stdout=fake_tty_stdout
        ) is False


# ----------------------------------------------------------------------
# Wave-4 audit MED-2 — --quiet must also silence the dep-check decoration
# ----------------------------------------------------------------------


def test_quiet_suppresses_dep_check_when_no_command(monkeypatch, capsys):
    """`dcent --quiet` with no subcommand must produce zero decoration.

    Previously banner.show() honoured --quiet but _print_dep_check()
    ran unconditionally. The 6 green/red dependency lines leaked even
    when the operator explicitly asked for silence.
    """
    from dcent_toolbox.cli import app as cli_app

    monkeypatch.setattr(sys, "argv", ["dcent", "--quiet"])
    try:
        cli_app.main()
    except SystemExit:
        pass
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    # Help still prints (argparse always does); dep check should NOT.
    assert "Dependency Check" not in combined
    assert "httpx:" not in combined


def test_json_format_suppresses_dep_check_when_no_command(monkeypatch, capsys):
    """`dcent --json` (no subcommand) suppresses the dep check too."""
    from dcent_toolbox.cli import app as cli_app

    monkeypatch.setattr(sys, "argv", ["dcent", "--json"])
    try:
        cli_app.main()
    except SystemExit:
        pass
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert "Dependency Check" not in combined


# ----------------------------------------------------------------------
# Renderables
# ----------------------------------------------------------------------

def test_glow_banner_returns_renderable():
    """glow_banner returns something rich can print without raising."""
    renderable = banner.glow_banner()
    assert renderable is not None

    # Capture-print into an in-memory console — must not raise.
    console = Console(file=io.StringIO(), force_terminal=False, width=120, record=True)
    console.print(renderable)
    captured = console.export_text()
    assert "DCENTRAL" in captured or "DCENT" in captured  # logo or subtitle visible
    assert len(captured.strip()) > 0


def test_logo_lines_have_six_rows():
    """LOGO block must match the HTML — exactly 6 lines."""
    assert len(banner.LOGO_LINES) == 6
    # All lines should be the same display width.
    widths = {len(line) for line in banner.LOGO_LINES}
    assert len(widths) == 1, f"Logo lines have uneven widths: {widths}"


def test_boot_lines_15_total_with_expected_tags():
    """BOOT_LINES is 15 entries; tag set is {BOOT, OK, GREETZ}."""
    assert len(banner.BOOT_LINES) == 15
    tags = {tag for tag, _ in banner.BOOT_LINES}
    assert tags == {"BOOT", "OK", "GREETZ"}

    # Exactly one greetz line, per the HTML.
    greetz_count = sum(1 for tag, _ in banner.BOOT_LINES if tag == "GREETZ")
    assert greetz_count == 1


# ----------------------------------------------------------------------
# boot_sequence timing
# ----------------------------------------------------------------------

def test_boot_sequence_fast_under_half_second():
    """DCENT_FAST_BOOT=1 collapses sleeps so the whole sequence is near-instant."""
    console = Console(file=io.StringIO(), force_terminal=False, width=120)
    env = {"DCENT_FAST_BOOT": "1"}

    start = time.monotonic()
    banner.boot_sequence(console, env=env)
    elapsed = time.monotonic() - start

    assert elapsed < 0.5, f"Fast boot took {elapsed:.3f}s — expected < 0.5s"


def test_boot_sequence_prints_each_line():
    """All 15 lines hit the console output."""
    sink = io.StringIO()
    console = Console(file=sink, force_terminal=False, width=120)
    banner.boot_sequence(console, env={"DCENT_FAST_BOOT": "1"})
    output = sink.getvalue()

    # Spot-check a representative line from each tag.
    assert "DCENTRAL RELEASE GROUP" in output  # BOOT line 0
    assert "bitcoin-core" in output            # OK line
    assert "Greetings to all the Open Source Miners" in output  # GREETZ


# ----------------------------------------------------------------------
# show() idempotency
# ----------------------------------------------------------------------

def test_show_is_idempotent_within_process(no_pytest_marker, fake_tty_stdout, monkeypatch):
    """Second call to show() must be a no-op even if conditions still hold."""
    sink = io.StringIO()
    console = Console(file=sink, force_terminal=False, width=120)

    # Force the gate open.
    monkeypatch.setattr(sys, "stdout", fake_tty_stdout)
    monkeypatch.setenv("DCENT_FAST_BOOT", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("DCENT_NO_BANNER", raising=False)

    banner.show(_ns(), console=console)
    first_len = len(sink.getvalue())
    assert first_len > 0

    banner.show(_ns(), console=console)
    assert len(sink.getvalue()) == first_len, "Second show() leaked output"


def test_show_no_op_when_suppressed():
    """Default test-process call (pytest visible) writes nothing."""
    sink = io.StringIO()
    console = Console(file=sink, force_terminal=False, width=120)

    banner.show(_ns(quiet=True), console=console)
    assert sink.getvalue() == ""


# ----------------------------------------------------------------------
# CLI subprocess smoke test
# ----------------------------------------------------------------------

def test_dcent_quiet_scan_help_emits_no_banner():
    """`dcent --quiet scan --help` should print no banner bytes."""
    env = dict(os.environ)
    env["DCENT_NO_BANNER"] = "1"   # belt + suspenders
    env["DCENT_FAST_BOOT"] = "1"
    env["NO_COLOR"] = "1"

    result = subprocess.run(
        [sys.executable, "-m", "dcent_toolbox.cli.app", "--quiet", "scan", "--help"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )

    combined = result.stdout + result.stderr
    # None of the boot tags should appear; help banner should be the
    # only output.
    assert "[BOOT]" not in combined
    assert "[ OK ]" not in combined
    assert "DCENTRAL RELEASE GROUP" not in combined
    # The actual help must still print.
    assert "scan" in combined.lower()


def test_dcent_json_scan_help_emits_no_banner():
    """`dcent --json scan --help` also stays quiet — JSON mode never gets the banner."""
    env = dict(os.environ)
    env["DCENT_FAST_BOOT"] = "1"
    env["NO_COLOR"] = "1"

    result = subprocess.run(
        [sys.executable, "-m", "dcent_toolbox.cli.app", "--json", "scan", "--help"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )

    combined = result.stdout + result.stderr
    assert "[BOOT]" not in combined
    assert "[ OK ]" not in combined
