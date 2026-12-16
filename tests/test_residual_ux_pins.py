"""Pure-function regression pins for the 2026-05-22 residual-UX closure.

These avoid Textual's ``run_test`` harness on purpose: the full
``test_miner_detail.py`` hangs under ``run_test`` on Windows hosts
(environmental — Linux CI is authoritative), so the detail-footer and
palette-ranking behaviors are pinned here at the unit level instead.
"""

from __future__ import annotations

from dcent_toolbox.tui.screens.detail import MinerDetailScreen
from dcent_toolbox.tui.tools.registry import _score, match_tools, ToolSpec


# ---------------------------------------------------------------------------
# Detail-screen per-tab footer (surfaces real tab-local actions)
# ---------------------------------------------------------------------------


def _detail_screen() -> MinerDetailScreen:
    # __init__ accepts a plain dict; no mount / event loop needed.
    return MinerDetailScreen({"ip": "192.168.1.10"})


def test_detail_footer_base_has_no_extra_actions():
    screen = _detail_screen()
    base = screen._footer_text(None)
    assert "Esc Close" in base
    assert "R Refresh" in base
    assert "F1 Help" in base
    assert "Fetch live info" not in base
    assert screen._footer_text("tab-unknown") == base


def test_detail_footer_surfaces_real_per_tab_actions():
    screen = _detail_screen()
    assert "Y Fetch live info" in screen._footer_text("tab-overview")
    assert "C Clean" in screen._footer_text("tab-security")
    assert "H Harden" in screen._footer_text("tab-security")
    assert "P Probe" in screen._footer_text("tab-boards")
    assert "Cycle profile" in screen._footer_text("tab-tuning")
    assert "Edit pools" in screen._footer_text("tab-pools")
    assert "Edit fan" in screen._footer_text("tab-thermal")


def test_detail_footer_unknown_tab_falls_back_to_base():
    screen = _detail_screen()
    assert screen._footer_text("tab-nonexistent") == screen._footer_text(None)


# ---------------------------------------------------------------------------
# Palette category-exact ranking tier
# ---------------------------------------------------------------------------


def _spec(name, category, title="", desc=""):
    return ToolSpec(
        name=name,
        title=title or name,
        risk="read",
        requires_target=False,
        supports_bulk=False,
        has_plan_mode=False,
        description=desc,
        category=category,
    )


def test_category_exact_query_groups_that_category_first():
    specs = [
        _spec("info", "core", desc="status"),
        _spec("audit", "security", desc="find backdoors"),
        _spec("harden", "security", desc="lock down"),
        # A non-security tool whose DESCRIPTION mentions security — must
        # rank BELOW the exact-category matches.
        _spec("scan", "core", desc="discover with security notes"),
    ]
    ranked = match_tools("security", specs)
    names = [s.name for s in ranked]
    # The two security-category tools come before the description hit.
    assert names.index("audit") < names.index("scan")
    assert names.index("harden") < names.index("scan")


def test_category_exact_scores_above_description_substring():
    sec = _spec("audit", "security")
    desc_hit = _spec("scan", "core", desc="security notes")
    assert _score("security", sec) < _score("security", desc_hit)


def test_name_match_still_beats_category_match():
    # An exact/prefix name hit must outrank a category hit.
    named = _spec("security-x", "core")
    cat = _spec("audit", "security")
    assert _score("security", named) < _score("security", cat)
