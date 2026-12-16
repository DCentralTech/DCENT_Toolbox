# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for ``dcent identify`` — the "Which Antminer do I have?" chooser.

Coverage contract (the lane's certification targets):

* **every registry Antminer row is reachable**: for each of the 57 enablement
  rows, the walk built from that row's own derived attributes returns the
  row, ranked first;
* **contradictory answers are handled** as honest conflict reports — never a
  crash, never a guessed target — naming the answer that eliminated the last
  candidates;
* **honesty**: candidate tiers are ``support_tier_for`` verbatim. Authenticated
  stock-input candidates outside the registry carry no tier. Hashboard count
  never filters;
* **--answers parsing** is strict (unknown keys/values raise with the valid
  vocabulary);
* the interactive walk is scripted end to end through the injected ``ask``.
"""

from __future__ import annotations

import argparse
import json

import pytest

from dcent_toolbox.core.identify_miner import (
    AnswersError,
    IdentifyResult,
    core_model_name,
    identify_from_answers,
    iter_registry_candidates,
    parse_answers,
    run_interactive,
    suggest_next_step,
)

# ── registry surface ─────────────────────────────────────────────────────────


def test_registry_candidates_cover_all_enablement_rows():
    cands = iter_registry_candidates()
    assert len(cands) >= 57, "the 57-row registry wave must all be identifiable"
    targets = {c.board_target for c in cands}
    # spot members of every generation + platform class
    for must in (
        "am1-s9",
        "am1-t9",
        "am2-s17e",
        "am2-t19",
        "am2-s19j",
        "am3-bb-s19jpro",
        "am3-s19k",
        "am3-s21",
        "am3-t21",
        "amlogic-s21xpimm",
        "cv1835-s19jpro",
        "bcb100-s19jpro",
        "am2-u3s21exph",
    ):
        assert must in targets, f"{must} missing from identify candidates"


def test_every_registry_row_has_derived_attributes():
    for cand in iter_registry_candidates():
        assert cand.generation, f"{cand.board_target}: no generation derived"
        assert cand.cooling in ("air", "hydro", "immersion")
        assert cand.control_board, f"{cand.board_target}: no control board derived"
        assert cand.pretty_model, f"{cand.board_target}: no pretty label"
        # tier honesty: same derivation preflight uses, never hand-set
        assert cand.tier in ("INSTALLABLE", "ENGINE-BETA", "NO-PUBLISHED-ROUTE")


def test_bitcoin_antminer_walk_excludes_other_families():
    targets = {c.board_target for c in identify_from_answers({}).candidates}
    assert targets.isdisjoint({"amlogic-u2l9h", "whatsminer-m60s", "avalon-nano3s"})


def test_only_one_installable_candidate_exists_and_it_is_am1_s9():
    installable = [
        c.board_target for c in iter_registry_candidates() if c.tier == "INSTALLABLE"
    ]
    assert installable == ["am1-s9"], (
        "the generated matrix grants exactly one first-install route today; "
        f"identify sees {installable}"
    )


# ── reachability: every registry row wins its own walk ──────────────────────


@pytest.mark.parametrize("cand", iter_registry_candidates(), ids=lambda c: c.board_target)
def test_every_registry_antminer_row_is_reachable(cand):
    """The walk built from a row's own attributes must return that row on top.

    This is the decision-tree completeness gate: no registry row may be
    unreachable through the question flow. The model answer is the
    sticker-form (core) name. Rows that share the same sticker model AND
    control board (the two Amlogic S19j Pro lab lanes) honestly tie at the
    top — the chooser never guesses between indistinguishable rows — so the
    invariant is: the row is present and in the TOP SCORE GROUP.
    """
    answers = {
        "cooling": cand.cooling,
        "series": cand.generation,
        "control_board": cand.control_board,
        "model": core_model_name(cand.pretty_model),
    }
    result = identify_from_answers(answers)
    assert result.ok, f"{cand.board_target}: its own answers found nothing"
    top_score = result.candidates[0].score
    me = [c for c in result.candidates if c.board_target == cand.board_target]
    assert me, f"{cand.board_target}: not among candidates"
    assert me[0].score == top_score, (
        f"{cand.board_target}: outranked (score {me[0].score} < {top_score}) "
        f"by {[c.board_target for c in result.candidates[:3]]}"
    )
    # When the row is uniquely identifiable from its own sticker walk it
    # must actually rank first (the tie case is only for same-sticker rows).
    sticker_ties = [
        c
        for c in result.candidates
        if core_model_name(c.pretty_model) == core_model_name(cand.pretty_model)
        and c.control_board == cand.control_board
    ]
    if len(sticker_ties) == 1:
        assert result.candidates[0].board_target == cand.board_target


def test_row_reachable_without_model_answer():
    """Even users who skip the model string reach every row (3 fixed answers)."""
    for cand in iter_registry_candidates():
        result = identify_from_answers(
            {
                "cooling": cand.cooling,
                "series": cand.generation,
                "control_board": cand.control_board,
            }
        )
        assert cand.board_target in [c.board_target for c in result.candidates], (
            f"{cand.board_target} not reachable without model string"
        )


def test_row_reachable_with_only_two_answers_when_unique():
    """cooling + series alone must suffice wherever that pair is unique
    (e.g. hydro + s17-generation has zero rows — that is the conflict path —
    but hydro + s9-generation reaches am1-s9-hydro exactly)."""
    result = identify_from_answers(
        {"cooling": "hydro", "series": "s9-generation"}
    )
    assert [c.board_target for c in result.candidates] == ["am1-s9-hydro"]
    assert result.candidates[0].tier == "NO-PUBLISHED-ROUTE"


# ── ranking + honesty on the flagship walks ─────────────────────────────────


def test_s19j_pro_walk_spans_control_boards_and_never_guesses():
    result = identify_from_answers(
        parse_answers("cooling=air,series=s19-generation,model=S19j Pro")
    )
    targets = {c.board_target for c in result.candidates}
    # every control-board family the registry holds for S19j Pro appears
    assert {
        "am3-bb-s19jpro",
        "am3-s19jproa",
        "am3-s19jproplus",
        "am3-s19jpro-aml",
        "cv1835-s19jpro",
        "bcb100-s19jpro",
        "am2-s19j",  # Xilinx S19j Pro boards alias onto the am2-s19j target
    } <= targets
    # exact-core rows outrank the weaker substring am2-s19
    board_order = [c.board_target for c in result.candidates]
    assert board_order.index("am2-s19") > board_order.index("am3-bb-s19jpro")
    # nothing claimed installable
    assert all(c.tier in ("ENGINE-BETA", "NO-PUBLISHED-ROUTE") for c in result.candidates)


def test_s9_walk_ranks_am1_s9_first_with_installable_tier():
    result = identify_from_answers(
        parse_answers("cooling=air,series=s9-generation,model=S9,hashboards=3")
    )
    assert result.candidates[0].board_target == "am1-s9"
    assert result.candidates[0].tier == "INSTALLABLE"
    assert result.confidence in ("medium", "high")
    # the S9 family siblings stay visible with their honest tiers
    names = {c.board_target: c.tier for c in result.candidates}
    assert names["am1-s9i"] == "ENGINE-BETA"
    assert names["am1-s9d"] == "NO-PUBLISHED-ROUTE"


@pytest.mark.parametrize(
    ("sticker", "target", "label"),
    [
        ("S21+", "amlogic-s21plus", "S21+"),
        ("Antminer S21++", "amlogic-s21plusplus", "S21++"),
        ("S21 Pro+", "amlogic-s21proplus", "S21 Pro+"),
    ],
)
def test_s21_plus_variants_match_the_exact_sticker(sticker, target, label):
    result = identify_from_answers(
        parse_answers(f"cooling=air,series=s21-generation,model={sticker},control_board=amlogic")
    )
    assert [(c.board_target, c.pretty_model, c.tier) for c in result.candidates] == [
        (target, label, "NO-PUBLISHED-ROUTE")
    ]


@pytest.mark.parametrize("sticker", ("Antminer S21e Hyd.", "S21e Hydro"))
def test_s21e_hydro_identifies_both_carriers_without_borrowing_support(sticker):
    answers = parse_answers(f"cooling=hydro,series=s21-generation,model={sticker}")
    result = identify_from_answers(answers)
    rows = {candidate.board_target: candidate for candidate in result.candidates}
    assert set(rows) == {"am2-s21e-hydro", "amlogic-s21ehydro"}
    assert rows["amlogic-s21ehydro"].tier == "NO-PUBLISHED-ROUTE"
    assert rows["amlogic-s21ehydro"].evidence_route_kind == ""

    xilinx, = identify_from_answers({**answers, "control_board": "xilinx"}).candidates
    assert xilinx.board_target == "am2-s21e-hydro" and xilinx.tier == "NO-PUBLISHED-ROUTE"
    assert xilinx.to_dict()["evidence_route_kind"] == "authenticated-stock-input-export"
    assert "board-advisor --board-target am2-s21e-hydro" in xilinx.to_dict()["next_step"]
    assert xilinx.support_label == "Stock boot inputs"

    target, = identify_from_answers({"model": "am2-s21e-hydro"}).candidates
    assert target.board_target == xilinx.board_target
    xp, = identify_from_answers({**answers, "model": "Antminer S21e XP Hyd."}).candidates
    assert xp.board_target == "am2-s21e-xp-hydro"


def test_s21e_hydro_interactive_walk_can_select_exact_xilinx_carrier():
    answers = iter(("hydro", "s21-generation", "S21e Hyd.", "xilinx", "3"))
    result = run_interactive(lambda prompt, choices: next(answers))
    assert [c.board_target for c in result.candidates] == ["am2-s21e-hydro"]


@pytest.mark.parametrize(
    ("sticker", "target"),
    [("S9i", "am1-s9i"), ("Antminer S9j", "am1-s9j"), ("AM1-S9K", "am1-s9k"),
     ("Bitmain Antminer S9 SE", "am1-s9se")],
)
def test_s9_variants_match_only_their_exact_sticker(sticker, target):
    result = identify_from_answers(parse_answers(f"model={sticker}"))
    assert [candidate.board_target for candidate in result.candidates] == [target]


def test_tier_on_candidates_is_support_tier_for_verbatim():
    from dcent_toolbox.core.install_preflight import support_tier_for

    for cand in iter_registry_candidates():
        assert cand.tier == support_tier_for(cand.board_target)


def test_suggest_next_step_never_overclaims():
    for cand in iter_registry_candidates():
        step = suggest_next_step(cand)
        assert "preflight" in step
        if cand.tier != "INSTALLABLE":
            lowered = step.lower()
            assert "first-install product route" not in lowered or "not" in lowered


# ── contradictory answers ────────────────────────────────────────────────────


def test_contradiction_hydro_s17_is_conflict_not_crash():
    result = identify_from_answers(
        parse_answers("cooling=hydro,series=s17-generation")
    )
    assert isinstance(result, IdentifyResult)
    assert not result.ok
    assert result.conflict, "conflict must carry a plain-language explanation"
    assert "s17-generation" in result.conflict, (
        "the explanation must name the answer that eliminated the last rows"
    )
    assert "eliminated" in result.conflict
    assert "fingerprint" in result.conflict, "conflict must point at fingerprint"


def test_contradiction_series_s19_generation_with_stm32_only_board():
    result = identify_from_answers(
        parse_answers("series=s19-generation,control_board=stm32")
    )
    assert result.ok  # bcb100-s19jpro IS s19-generation + stm32
    assert [c.board_target for c in result.candidates] == ["bcb100-s19jpro"]


def test_contradiction_unknown_model_string_with_strict_series():
    result = identify_from_answers(
        parse_answers("series=s21-generation,model=Z15")
    )
    assert not result.ok
    assert result.conflict


def test_conflict_result_serializes_to_json():
    result = identify_from_answers(parse_answers("cooling=hydro,series=s17-generation"))
    payload = json.loads(json.dumps(result.to_dict()))
    assert payload["schema"] == "dcent-identify/1"
    assert payload["conflict"]
    assert payload["candidates"] == []


# ── hashboard answers never filter ───────────────────────────────────────────


def test_hashboards_never_changes_candidates():
    base = identify_from_answers(parse_answers("cooling=air,series=s19-generation"))
    for hb in ("1", "2", "3", "unsure"):
        other = identify_from_answers(
            parse_answers(f"cooling=air,series=s19-generation,hashboards={hb}")
        )
        assert [c.board_target for c in other.candidates] == [
            c.board_target for c in base.candidates
        ], f"hashboards={hb} must not filter"


def test_hashboard_note_is_guidance_only():
    odd = identify_from_answers(
        parse_answers("cooling=air,series=s19-generation,hashboards=1")
    )
    assert odd.hashboard_note
    assert "does NOT change" in odd.hashboard_note or "does not change" in odd.hashboard_note


# ── --answers parsing ────────────────────────────────────────────────────────


def test_parse_answers_accepts_spaces_in_model():
    answers = parse_answers("cooling=air, model=S19j Pro ,series=s19-generation")
    assert answers == {
        "cooling": "air",
        "model": "S19j Pro",
        "series": "s19-generation",
    }


def test_parse_answers_rejects_unknown_key():
    with pytest.raises(AnswersError, match="unknown answer key"):
        parse_answers("colour=red")


def test_parse_answers_rejects_unknown_value():
    with pytest.raises(AnswersError, match="unknown cooling"):
        parse_answers("cooling=liquid-nitrogen")


def test_parse_answers_rejects_non_pair():
    with pytest.raises(AnswersError, match="key=value"):
        parse_answers("air")


# ── interactive walk (scripted) ──────────────────────────────────────────────


def test_interactive_full_walk_to_single_beaglebone_candidate():
    script = iter(["air", "s19-generation", "S19j Pro", "beaglebone", "3"])
    result = run_interactive(lambda prompt, choices: next(script))
    assert [c.board_target for c in result.candidates] == ["am3-bb-s19jpro"]
    assert result.confidence == "high"
    assert result.answers["hashboards"] == "3"


def test_interactive_conflict_stops_early_with_honest_report():
    script = iter(["hydro", "s17-generation"])
    result = run_interactive(lambda prompt, choices: next(script))
    assert not result.ok
    assert result.conflict


def test_interactive_skips_control_board_when_single_platform_left():
    # s9-generation + air leaves only Xilinx rows: the control-board question
    # must be skipped (nothing to discriminate), so the script has 4 answers.
    script = iter(["air", "s9-generation", "S9i", "3"])
    result = run_interactive(lambda prompt, choices: next(script))
    assert result.candidates[0].board_target == "am1-s9i"
    assert "control_board" not in result.answers


def test_interactive_unsure_everywhere_stays_honest_and_broad():
    # cooling, series, model (empty=skip), control board, hashboards
    script = iter(["unsure", "unsure", "", "unsure", "unsure"])
    result = run_interactive(lambda prompt, choices: next(script))
    assert result.ok
    # 66 registry candidates since the r-queue-rows lane registered the
    # catalog-sweep R1-R7 rows (2026-10-13; 59 -> 66; prior floors: 57);
    # 68 since the s19-refresh-rows lane registered the beyond-catalog
    # S19 (88)/(126) refreshes (2026-10-13); 69 since the silicon-rows
    # lane registered the R9 air S19 XP+ (2026-10-13).
    assert len(result.candidates) >= 69
    assert result.confidence == "low"


# ── CLI surface ──────────────────────────────────────────────────────────────


def test_cli_registers_identify_subcommand():
    from dcent_toolbox.cli.commands import identify as identify_cmd

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="cmd")
    identify_cmd.register(subparsers)
    args = parser.parse_args(["identify", "--answers", "series=s19-generation", "--json"])
    assert args.func is identify_cmd.run


def test_cli_answers_json_output_shape(capsys):
    from dcent_toolbox.cli.commands import identify as identify_cmd

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="cmd")
    identify_cmd.register(subparsers)
    args = parser.parse_args(
        ["identify", "--answers", "series=s9-generation,model=S9", "--json"]
    )
    with pytest.raises(SystemExit) as excinfo:
        identify_cmd.run(args)
    assert excinfo.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == "dcent-identify/1"
    assert payload["answers"]["series"] == "s9-generation"
    targets = [c["board_target"] for c in payload["candidates"]]
    assert targets[0] == "am1-s9"
    assert payload["candidates"][0]["support_tier"] == "INSTALLABLE"
    assert payload["candidates"][0]["tier_plain"]


def test_cli_bad_answers_exits_two(capsys):
    from dcent_toolbox.cli.commands import identify as identify_cmd

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="cmd")
    identify_cmd.register(subparsers)
    args = parser.parse_args(["identify", "--answers", "nope=wrong"])
    with pytest.raises(SystemExit) as excinfo:
        identify_cmd.run(args)
    assert excinfo.value.code == 2


def test_cli_markdown_render_conflict_and_candidate_paths(capsys):
    from dcent_toolbox.cli.commands import identify as identify_cmd

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="cmd")
    identify_cmd.register(subparsers)

    # conflict path renders a markdown report, exit 0 (honest answer, not failure)
    args = parser.parse_args(
        ["identify", "--answers", "cooling=hydro,series=s17-generation", "--markdown"]
    )
    with pytest.raises(SystemExit) as excinfo:
        identify_cmd.run(args)
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "No registry match" in out
    assert "eliminated" in out

    # candidate path renders the ranked table with tiers + next steps
    args = parser.parse_args(
        ["identify", "--answers", "series=s9-generation,model=S9", "--markdown"]
    )
    with pytest.raises(SystemExit):
        identify_cmd.run(args)
    out = capsys.readouterr().out
    assert "am1-s9" in out
    assert "INSTALLABLE" in out
    assert "preflight" in out
