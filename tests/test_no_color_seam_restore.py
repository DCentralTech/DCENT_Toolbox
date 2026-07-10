"""V2-X4 regression pin — the NO_COLOR seam must not leak class/env state.

Demoscene-review-v2 found that `tui.app.run()`'s NO_COLOR activation seam
mutated `DcentToolboxTUI.CSS` / `.CSS_PATH` (class attrs) and
`TEXTUAL_COLOR_SYSTEM` (process env) with no restore — so the first
NO_COLOR launch in a process permanently degraded truecolor for every
later in-process `run()` / test. The fix snapshots that state and restores
it in `finally` (the running app keeps its resolved CSS, captured at
construction; only the leaked class/env state rolls back).

These tests drive the real `tui.app.run()` with the blocking `App.run()`
patched to a no-op, and assert the class/env state is restored. They FAIL
on the pre-fix code (no `finally` restore) and PASS after.
"""

from __future__ import annotations

import os

import pytest

from dcent_toolbox.tui import app as app_module
from dcent_toolbox.tui.app import DcentToolboxTUI


@pytest.fixture()
def _no_blocking_run(monkeypatch):
    """Patch the blocking Textual ``App.run`` so ``tui.app.run`` returns."""
    monkeypatch.setattr(DcentToolboxTUI, "run", lambda self: None)


def _snapshot():
    return (
        DcentToolboxTUI.CSS,
        DcentToolboxTUI.CSS_PATH,
        os.environ.get("TEXTUAL_COLOR_SYSTEM"),
    )


def test_no_color_run_restores_class_and_env_state(
    _no_blocking_run, monkeypatch
):
    """After a NO_COLOR launch, class CSS/CSS_PATH + env are rolled back."""
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.delenv("TEXTUAL_COLOR_SYSTEM", raising=False)

    before = _snapshot()
    assert before[1] is not None, (
        "precondition: CSS_PATH is set on the class by default (truecolor)"
    )

    rc = app_module.run(use_mock=True, show_splash=False)
    assert rc == 0

    after = _snapshot()
    assert after == before, (
        "V2-X4: the NO_COLOR seam leaked class/env state across run() — "
        f"before={before!r} after={after!r}"
    )
    # Specifically: CSS_PATH must NOT be left at None (the degraded-mode
    # value the seam sets); TEXTUAL_COLOR_SYSTEM must NOT be left written.
    assert DcentToolboxTUI.CSS_PATH is not None
    assert "TEXTUAL_COLOR_SYSTEM" not in os.environ


def test_second_run_after_no_color_starts_clean(
    _no_blocking_run, monkeypatch
):
    """A NO_COLOR run followed by a normal run does not inherit the
    degraded stylesheet (the actual user-facing bug)."""
    truecolor_csspath = DcentToolboxTUI.CSS_PATH

    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.delenv("TEXTUAL_COLOR_SYSTEM", raising=False)
    app_module.run(use_mock=True, show_splash=False)

    # Second launch, NO_COLOR cleared: the class must be back to truecolor.
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("TEXTUAL_COLOR_SYSTEM", raising=False)
    assert DcentToolboxTUI.CSS_PATH == truecolor_csspath, (
        "V2-X4: a second run() after NO_COLOR still saw the degraded "
        "CSS_PATH — class-attr leak not restored"
    )
    rc = app_module.run(use_mock=True, show_splash=False)
    assert rc == 0
    assert DcentToolboxTUI.CSS_PATH == truecolor_csspath


def test_seam_restores_even_if_app_run_raises(monkeypatch):
    """The restore is in `finally` — it must run even if app.run() raises."""
    def _boom(self):
        raise RuntimeError("simulated TUI crash")

    monkeypatch.setattr(DcentToolboxTUI, "run", _boom)
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.delenv("TEXTUAL_COLOR_SYSTEM", raising=False)

    before = _snapshot()
    with pytest.raises(RuntimeError, match="simulated TUI crash"):
        app_module.run(use_mock=True, show_splash=False)
    assert _snapshot() == before, (
        "V2-X4: state must be restored even when app.run() raises"
    )
