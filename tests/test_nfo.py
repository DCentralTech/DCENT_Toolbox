"""Tests for ``dcent nfo`` — the DCENTRAL release-group scene artifact.

Covers:
* the on-disk ``dcent.nfo`` exists, is 80-col-safe ASCII/ANSI scene art,
* ``dcent nfo`` prints it (registered command, run() emits the body),
* ``--no-color`` / ``NO_COLOR`` / non-tty → plain (no ANSI escapes),
* a colour-capable tty path emits the neon glow,
* the embedded fallback is byte-identical to the on-disk file.
"""

from __future__ import annotations

import argparse
import io
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import nfo as nfo_cmd


_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_NFO_PATH = _PROJECT_ROOT / "dcent.nfo"


def test_dcent_nfo_file_exists():
    assert _NFO_PATH.is_file(), f"{_NFO_PATH} must ship as a scene artifact"


def test_nfo_is_scene_art_with_required_sections():
    text = _NFO_PATH.read_text(encoding="utf-8")
    # Compact form (collapse all whitespace) so spaced scene headers
    # like "D C E N T R A L   R E L E A S E   G R O U P" still match.
    compact = "".join(text.split())
    # Group tag + canonical NFO sections.
    assert "DCENTRALRELEASEGROUP" in compact
    assert "INSTALLNOTES" in compact
    assert "GREETS" in compact
    # Greets roster: legitimate FOSS/RE crews + demoscene genre respect only
    # (no software-piracy crack-group names).
    assert "MUJINA" in text
    assert "NERDMINER" in text
    assert "DEMOSCENE" in text
    assert "ASIC-RS" in text  # pyasic RIP / asic-rs crowned
    # Piracy / warez crack-group greets must never reappear.
    for crew in ("RAZOR 1911", "SKIDROW", "RELOADED", "FAIRLIGHT", "HOODLUM"):
        assert crew not in text, f"piracy crew {crew!r} leaked back into the NFO"
    assert "KRYPT" in text
    assert "PARTIAL is not PROVEN" in text
    assert "No cloud. No DevFee. No license server." in text
    assert "Bitcoin Mining Hackers" in text
    assert "Laval" not in text
    assert "Quebec" not in text
    assert "Canada" not in text
    # Shade-block scene ornament present.
    assert "░▒▓" in text and "▓▒░" in text


def test_nfo_lines_fit_80_columns():
    for i, line in enumerate(
        _NFO_PATH.read_text(encoding="utf-8").splitlines()
    ):
        assert len(line) <= 80, f"line {i+1} exceeds 80 cols: {line!r}"


def test_load_nfo_text_returns_body():
    body = nfo_cmd.load_nfo_text()
    assert "DCENT_TOOLBOX" in body
    assert "GREETS" in body.replace(" ", "")


def test_embedded_matches_on_disk():
    """The embedded fallback (used for installed wheels) must stay
    byte-identical to the shipped dcent.nfo scene artifact."""
    on_disk = _NFO_PATH.read_text(encoding="utf-8")
    embedded = nfo_cmd._EMBEDDED_NFO
    assert embedded == on_disk, (
        "dcent.nfo and nfo._EMBEDDED_NFO have diverged — regenerate the "
        "embedded constant from the on-disk file."
    )


def _run_capture(args: argparse.Namespace, monkeypatch) -> str:
    buf = io.StringIO()
    monkeypatch.setattr(nfo_cmd.sys, "stdout", buf)
    nfo_cmd.run(args)
    return buf.getvalue()


def test_run_prints_nfo_plain_under_pytest(monkeypatch):
    # Under pytest, _should_color() returns False → plain (no ANSI).
    args = argparse.Namespace(no_color=False)
    out = _run_capture(args, monkeypatch)
    assert "DCENT_TOOLBOX" in out
    assert "\033[" not in out, "must be plain ASCII (no ANSI) under pytest"


def test_run_no_color_flag_is_plain(monkeypatch):
    args = argparse.Namespace(no_color=True)
    out = _run_capture(args, monkeypatch)
    assert "\033[" not in out
    assert "GREETS" in out.replace(" ", "")


def test_no_color_env_forces_plain(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert (
        nfo_cmd._should_color(argparse.Namespace(no_color=False)) is False
    )


def test_should_color_true_only_for_opt_in_tty(monkeypatch):
    # Simulate a colour-capable tty with pytest not in the picture.
    class _TTY(io.StringIO):
        def isatty(self) -> bool:  # noqa: D401
            return True

    fake_env: dict[str, str] = {}
    fake_mods = {}  # 'pytest' absent → emulate non-pytest process
    monkeypatch.setattr(
        nfo_cmd.sys, "modules", fake_mods, raising=False
    )
    assert (
        nfo_cmd._should_color(
            argparse.Namespace(no_color=False),
            stdout=_TTY(),
            env=fake_env,
        )
        is True
    )


def test_colorize_glows_ornament_lines_only():
    sample = "░▒▓ ════ ▓▒░\n   PRODUCT .... DCENT_TOOLBOX"
    out = nfo_cmd._colorize(sample)
    lines = out.splitlines()
    assert lines[0].startswith("\033[")  # ornament line glows
    assert "\033[" not in lines[1]  # credit/text line stays default fg


def test_nfo_command_is_registered():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    nfo_cmd.register(sub)
    ns = parser.parse_args(["nfo", "--no-color"])
    assert ns.no_color is True
    assert getattr(ns, "func", None) is nfo_cmd.run


def test_nfo_in_commands_allowlist():
    from dcent_toolbox.cli.commands import COMMANDS

    assert nfo_cmd in COMMANDS
