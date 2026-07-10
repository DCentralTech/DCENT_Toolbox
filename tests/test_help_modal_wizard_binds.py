"""F1 HelpModal lists every wizard keybind with the CURRENT post-W0
chords (audit 18 F-1).

The F1 modal is the self-declared single source of truth for "what
keys does this TUI respond to". S2 added 9 wizard chords; none were in
the modal. W0-A2 then remapped the 5 persona wizards off readline
Ctrl+H/D/E/F/U onto a consistent Ctrl+Shift+* namespace. This test
pins that every wizard has an on-screen breadcrumb with the chord that
is actually wired today.
"""

from __future__ import annotations

from dcent_toolbox.tui.widgets.help import _HELP_ROWS
from dcent_toolbox.tui.persona_bindings import PERSONA_BINDINGS


def _help_index() -> dict[str, str]:
    # key (normalized lower) -> action text
    return {k.strip().lower(): a for (k, a, _ctx) in _HELP_ROWS}


# The CURRENT post-W0 chords (verified against app.py / screens/main.py
# / persona_bindings.py at authoring time).
EXPECTED_WIZARD_CHORDS = {
    "ctrl+b": "BMU",
    "ctrl+d": "SD-card",
    "ctrl+n": "NAND",
    "ctrl+u": "SSH",
    "i": "Install DCENT_OS",
    "ctrl+shift+a": "DCENT_axe",
    "ctrl+shift+r": "Recovery",
    "ctrl+shift+h": "Space Heater",
    "ctrl+shift+f": "Fleet Onboarding",
    "ctrl+shift+b": "Revert-to-Stock",
    "ctrl+shift+e": "RE Session",
}


def test_global_scene_chrome_chords_are_listed() -> None:
    idx = _help_index()
    assert "b" in idx
    assert "demoscene fx" in idx["b"].lower()
    assert "l" in idx
    assert "logo" in idx["l"].lower()


def test_every_wizard_chord_is_listed_in_help_modal():
    idx = _help_index()
    for chord, needle in EXPECTED_WIZARD_CHORDS.items():
        assert chord in idx, f"F1 HelpModal missing wizard chord {chord!r}"
        assert needle.lower() in idx[chord].lower(), (
            f"{chord!r} row text {idx[chord]!r} should mention {needle!r}"
        )


def test_help_modal_chords_match_actual_persona_bindings():
    """The 5 persona chords in the modal must equal the chords actually
    wired in PERSONA_BINDINGS (not the obsolete pre-W0 Ctrl+R/H/F/E)."""
    wired = {b.key.lower() for b in PERSONA_BINDINGS}
    idx = _help_index()
    for chord in wired:
        assert chord in idx, (
            f"persona chord {chord!r} is wired but absent from F1 help"
        )
    # No obsolete bare readline persona chords leaked in.
    assert "ctrl+r" not in wired  # was the pre-W0 Recovery chord
    assert "ctrl+h" not in wired  # was the pre-W0 Space Heater chord


def test_no_wizard_left_without_a_breadcrumb():
    """Audit F-1: every one of the 11 wizards must have a breadcrumb."""
    idx = _help_index()
    listed = " ".join(idx.values()).lower()
    for token in (
        "bmu",
        "sd-card",
        "nand",
        "ssh enabler",
        "recovery",
        "space heater",
        "fleet onboarding",
        "revert-to-stock",
        "re session",
        "install dcent_os",
        "install dcent_axe",
    ):
        assert token in listed, f"no on-screen breadcrumb for {token!r}"


def test_wizards_context_block_present():
    contexts = {ctx for (_k, _a, ctx) in _HELP_ROWS}
    assert "Wizards" in contexts


def test_help_modal_lists_bundled_reading_palette_commands():
    idx = _help_index()
    assert "read-bitcoin-whitepaper" in idx
    assert "bitcoin whitepaper" in idx["read-bitcoin-whitepaper"].lower()
    assert "read-cyberspace-independence" in idx
    assert "cyberspace declaration" in idx["read-cyberspace-independence"].lower()


def test_help_modal_lists_detail_screen_operator_keys():
    rows = {
        k.strip().lower(): a
        for (k, a, ctx) in _HELP_ROWS
        if ctx == "Miner detail"
    }
    for chord, needle in {
        "tab / shift+tab": "Switch detail tabs",
        "r": "Refresh active detail tab",
        "esc": "Return to fleet view",
        "/": "Filter log excerpts",
    }.items():
        assert chord in rows
        assert needle.lower() in rows[chord].lower()
    contexts = {ctx for (_k, _a, ctx) in _HELP_ROWS}
    assert "Miner detail" in contexts
