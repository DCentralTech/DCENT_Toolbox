"""ToolSpec naming hygiene + ranked palette match (audit 18 F-3 / F-6).

* the 6 snake_case specs are kebab-ADDRESSABLE (alias + matcher),
* the snake dispatch keys stay byte-identical (screens/main.py +
  verify.py route by literal string — must NOT break),
* list_tools() returns each tool exactly once (no alias duplicates —
  the palette must never show a tool twice),
* the runtime duplicate-detection guard stays green (deliberate
  aliases are not collisions; a real collision still raises),
* match_tools() is ranked + subsequence + `-`/`_`-normalized,
* closest_tool_names() gives a did-you-mean.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.tui.tools import list_tools
from dcent_toolbox.tui.tools.registry import (
    _REGISTRY,
    _KEBAB_ALIASES,
    match_tools,
    closest_tool_names,
)


SNAKE_SPECS = {
    "recovery_wizard",
    "space_heater_wizard",
    "fleet_onboarding_wizard",
    "revert_to_stock_wizard",
    "re_session_wizard",
    "verify_mining_proof",
}


def test_exactly_the_six_snake_specs_have_kebab_aliases():
    assert set(_KEBAB_ALIASES) == SNAKE_SPECS


def test_dispatch_keys_stay_byte_identical():
    # screens/main.py compares spec.name == "recovery_wizard" etc., and
    # tui/install/wizard_steps/verify.py calls
    # run_tool('verify_mining_proof', ...). Those literal keys must not
    # have changed.
    names = {s.name for s in list_tools()}
    for canonical in SNAKE_SPECS:
        assert canonical in names, f"dispatch key {canonical!r} vanished"
        assert canonical in _REGISTRY


def test_kebab_alias_resolves_to_same_entry():
    for canonical, kebab in _KEBAB_ALIASES.items():
        assert _REGISTRY[kebab] is _REGISTRY[canonical]


def test_list_tools_has_no_alias_duplicates():
    specs = list_tools()
    ids = [id(s) for s in specs]
    assert len(set(ids)) == len(ids), "alias leaked a duplicate spec"
    names = [s.name for s in specs]
    # Kebab alias names are NOT separate list entries.
    for kebab in _KEBAB_ALIASES.values():
        assert kebab not in names


def test_duplicate_guard_still_raises_on_real_collision(monkeypatch):
    import dcent_toolbox.tui.tools.registry as reg

    # A bogus alias pointing at a name that is a *distinct* real spec
    # must raise — the guard is alias-aware, not disabled.
    bad = dict(reg._KEBAB_ALIASES)
    bad["recovery_wizard"] = "info"  # 'info' is a distinct real tool
    monkeypatch.setattr(reg, "_KEBAB_ALIASES", bad)
    with pytest.raises(RuntimeError, match="collides"):
        reg._build_registry()


def test_stale_alias_canonical_raises(monkeypatch):
    import dcent_toolbox.tui.tools.registry as reg

    bad = dict(reg._KEBAB_ALIASES)
    bad["nonexistent_spec_xyz"] = "nope-xyz"
    monkeypatch.setattr(reg, "_KEBAB_ALIASES", bad)
    with pytest.raises(RuntimeError, match="canonical missing"):
        reg._build_registry()


def test_match_kebab_query_finds_snake_spec():
    for canonical, kebab in _KEBAB_ALIASES.items():
        hits = match_tools(kebab)
        assert hits, f"kebab query {kebab!r} matched nothing"
        assert hits[0].name == canonical


def test_match_is_ranked_exact_beats_loose():
    # 'info' is an exact name; it must rank first for query 'info'.
    hits = match_tools("info")
    assert hits[0].name == "info"


def test_match_subsequence_fallback():
    # 'vmp' is a subsequence of verify_mining_proof's name.
    hits = match_tools("vmp")
    assert any(h.name == "verify_mining_proof" for h in hits)


def test_match_dash_underscore_insensitive():
    a = [s.name for s in match_tools("recovery-wizard")]
    b = [s.name for s in match_tools("recovery_wizard")]
    assert a == b
    assert "recovery_wizard" in a


def test_empty_query_returns_full_catalog():
    assert len(match_tools("")) == len(list_tools())


def test_did_you_mean_on_typo():
    sugg = closest_tool_names("recvery")
    assert any("recovery" in s for s in sugg)


def test_did_you_mean_empty_for_blank():
    assert closest_tool_names("   ") == []
