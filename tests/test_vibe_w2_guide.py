"""Vibe Wave V2-GUIDE regression pins.

Covers the three V2-GUIDE deliverables:

* **V2-X3** — :class:`GroupTag` is exported from ``tui.widgets`` (it was
  built + tested in V1 but never exported / mounted) AND it is composed
  on the boot splash (the scene crew sigil now actually renders), with
  ``--no-fx`` keeping it static (no flicker timer).
* **V2-M6** — ``dcent nfo`` is discoverable from the curated guides:
  the ``re`` + ``getting-started`` help topics list it, and the F1
  HelpModal has a row for it.
* **V2-M7** — the boot-splash welcome line was rewritten to the
  ``dcent.nfo`` scene-voice ``presents``-line idiom (no longer the old
  enterprise-onboarding "WELCOME TO …" string).
"""

from __future__ import annotations

import pytest

textual = pytest.importorskip("textual")


# ---------------------------------------------------------------------
# V2-X3 — GroupTag export
# ---------------------------------------------------------------------


def test_group_tag_is_exported_from_tui_widgets():
    """The scene crew sigil must be importable from the widgets package
    (it was authored in V1 but never exported — mounted in 0 screens)."""
    from dcent_toolbox.tui import widgets

    assert hasattr(widgets, "GroupTag")
    assert "GroupTag" in widgets.__all__
    # Importing directly off the package must yield the real class.
    from dcent_toolbox.tui.widgets import GroupTag as ExportedGroupTag
    from dcent_toolbox.tui.widgets.group_tag import GroupTag as RealGroupTag

    assert ExportedGroupTag is RealGroupTag
    # The text constant comes along too.
    assert "GROUP_TAG_TEXT" in widgets.__all__
    from dcent_toolbox.tui.widgets import GROUP_TAG_TEXT

    assert "DCENTRAL R.G." in GROUP_TAG_TEXT


# ---------------------------------------------------------------------
# V2-X3 — GroupTag mounted on the boot splash
# ---------------------------------------------------------------------


def test_boot_splash_compose_yields_group_tag_fx_plumbed():
    """The boot splash compose() body must yield exactly one
    ``GroupTag(fx=self._fx, ...)`` so the scene crew sigil renders and
    honors ``--no-fx``. (Textual's compose() can't run without an active
    app — the under-Pilot tests below exercise the real mount; this
    source-level pin guards the wiring without a harness.)"""
    import inspect

    from dcent_toolbox.tui.screens import boot_splash

    src = inspect.getsource(boot_splash.BootSplashScreen.compose)
    assert "GroupTag(" in src, "boot splash compose() must yield a GroupTag"
    assert "fx=self._fx" in src, "GroupTag must be fx-plumbed (--no-fx safe)"
    assert src.count("GroupTag(") == 1, "exactly one GroupTag on the splash"
    assert "boot-splash-grouptag" in src


@pytest.mark.asyncio
async def test_boot_splash_group_tag_renders_under_pilot_fx_on():
    """Under a real Textual harness the GroupTag mounts + arms its
    flicker timer when fx=True."""
    from textual.app import App

    from dcent_toolbox.tui.screens.boot_splash import BootSplashScreen
    from dcent_toolbox.tui.widgets.group_tag import GroupTag

    class _Host(App):
        def on_mount(self) -> None:
            self.push_screen(
                BootSplashScreen("AB", auto_dismiss_ms=30_000, fx=True)
            )

    async with _Host().run_test() as pilot:
        await pilot.pause()
        await pilot.pause()
        screen = pilot.app.screen
        tag = screen.query_one("#boot-splash-grouptag", GroupTag)
        assert tag is not None
        # fx=True → a flicker timer is armed.
        assert tag.flicker_active is True


@pytest.mark.asyncio
async def test_boot_splash_group_tag_no_fx_is_static_no_timer():
    """--no-fx (fx=False): the GroupTag mounts but starts NO flicker
    timer (static sigil — no churn / no leak)."""
    from textual.app import App

    from dcent_toolbox.tui.screens.boot_splash import BootSplashScreen
    from dcent_toolbox.tui.widgets.group_tag import GroupTag

    class _Host(App):
        def on_mount(self) -> None:
            self.push_screen(
                BootSplashScreen("AB", auto_dismiss_ms=30_000, fx=False)
            )

    async with _Host().run_test() as pilot:
        await pilot.pause()
        await pilot.pause()
        screen = pilot.app.screen
        tag = screen.query_one("#boot-splash-grouptag", GroupTag)
        assert tag is not None
        # fx=False → NO flicker timer ever armed.
        assert tag.flicker_active is False
        assert tag.current_frame_text() == "▓▒░ [ DCENTRAL R.G. ] ░▒▓"


# ---------------------------------------------------------------------
# V2-M7 — scene-voice welcome line
# ---------------------------------------------------------------------


def test_welcome_line_is_scene_voice_presents_idiom():
    """The boot-splash welcome text must be the dcent.nfo presents-line
    idiom, NOT the old enterprise-onboarding 'WELCOME TO …' string."""
    from dcent_toolbox.tui.screens import boot_splash

    text = boot_splash._WELCOME_TEXT
    assert text == "DCENTRAL presents :: DCENT_TOOLBOX"
    assert "WELCOME TO" not in text
    # The scene `presents`-line idiom (mirrors dcent.nfo:14).
    assert "DCENTRAL" in text
    assert "presents" in text
    assert "DCENT_TOOLBOX" in text
    # Underline machinery still adapts to the new length.
    assert boot_splash._WELCOME_UNDERLINE == "═" * len(text)


def test_welcome_line_matches_the_nfo_presents_idiom():
    """The splash presents-line must echo the canonical dcent.nfo
    presents-line (whitespace-collapsed comparison so the NFO's
    letter-spaced form still matches)."""
    from pathlib import Path

    from dcent_toolbox.tui.screens import boot_splash

    nfo_path = Path(__file__).resolve().parents[1] / "dcent.nfo"
    nfo_compact = "".join(nfo_path.read_text(encoding="utf-8").split())
    welcome_compact = "".join(boot_splash._WELCOME_TEXT.split())
    # "DCENTRALpresents::DCENT_TOOLBOX" must be a substring of the
    # whitespace-collapsed NFO (which carries the spaced presents-line).
    assert welcome_compact in nfo_compact


def test_splash_budget_unchanged():
    """V2-M7 only swaps the text — the 1.5 s budget is LOCKED."""
    from dcent_toolbox.tui.screens import boot_splash

    assert boot_splash.DEFAULT_AUTO_DISMISS_MS == 1500
    assert boot_splash._PHASE_TYPEWRITER_END_MS == 1500
    assert boot_splash._TYPEWRITER_INTERVAL_S == 0.025


# ---------------------------------------------------------------------
# V2-M6 — `dcent nfo` discoverability
# ---------------------------------------------------------------------


def test_help_topic_re_lists_nfo():
    from dcent_toolbox.cli.help_content import TOPIC_REGISTRY

    re_topic = TOPIC_REGISTRY["re"]
    assert "nfo" in re_topic.commands_in_topic
    assert "dcent nfo" in re_topic.workflow_example


def test_help_topic_getting_started_lists_nfo():
    from dcent_toolbox.cli.help_content import TOPIC_REGISTRY

    gs = TOPIC_REGISTRY["getting-started"]
    assert "nfo" in gs.commands_in_topic
    assert "dcent nfo" in gs.workflow_example


def test_help_topic_nfo_resolves_to_a_real_command():
    """`nfo` must be a registered top-level subcommand (so the
    test_help_topics cross-check stays green)."""
    import argparse

    from dcent_toolbox.cli.commands import register_all

    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    register_all(sub)
    assert "nfo" in sub.choices


def test_f1_help_modal_lists_nfo():
    """The F1 HelpModal (self-declared single source of truth) must
    have a row teaching `dcent nfo`."""
    from dcent_toolbox.tui.widgets.help import _HELP_ROWS

    joined = " ".join(
        f"{k} {a} {ctx}" for (k, a, ctx) in _HELP_ROWS
    ).lower()
    assert "dcent nfo" in joined
    assert "nfo" in joined
    # The row should describe the scene release NFO.
    nfo_rows = [
        (k, a, ctx)
        for (k, a, ctx) in _HELP_ROWS
        if "nfo" in k.lower() or "nfo" in a.lower()
    ]
    assert nfo_rows, "F1 HelpModal must have an `dcent nfo` row"
    _k, action, _ctx = nfo_rows[0]
    assert "nfo" in action.lower()
