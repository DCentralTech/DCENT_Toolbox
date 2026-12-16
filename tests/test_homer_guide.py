# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-9 Homer guided installer (``dcent install --guide``) — honesty tests.

Covers the state machine, every refusal path, the dry-run / --yes postures,
the wrong-model and no-miner guards, a whole-registry badge-honesty sweep
(no selectable route without an admitted compat verdict; the certified badge
exists ONLY where the generated matrix grants ``public_beta_install`` — no
silent C1 flips), and byte snapshots of the Homer copy so jargon cannot
creep back in.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from dcent_toolbox.core.homer_guide import (
    BADGE_CERTIFIED,
    BADGE_NOT_YET,
    BADGE_SD_TRIAL,
    BADGE_UPGRADE,
    CONFIRM_WORD,
    GuideDetection,
    LockedCard,
    NO_MINER_CAUSES,
    OUTCOME_CONFIRM_REQUIRED,
    OUTCOME_DRY_RUN,
    OUTCOME_NO_MINER,
    OUTCOME_NOT_SUPPORTED,
    OUTCOME_PREFLIGHT_BLOCKED,
    OUTCOME_READY,
    OUTCOME_STOPPED,
    OUTCOME_UNIDENTIFIED,
    build_backup_card,
    build_confirm_card,
    build_dry_run_plan,
    build_guide_plan,
    build_post_install_card,
    guide_detect_from_observation,
    guide_pick,
    no_miner_refusal,
    no_target_detection,
    render_guide_plan_lines,
    run_guide,
    translate_preflight,
)
from dcent_toolbox.core.install_preflight import (
    PreflightCheck,
    PreflightStatus,
)

TOOLBOX_ROOT = Path(__file__).resolve().parents[1]


# ── fixtures / helpers ───────────────────────────────────────────────────────


def _det(board: str, firmware: str = "stock", ip: str = "192.0.2.10") -> GuideDetection:
    return guide_detect_from_observation(
        board, firmware=firmware, target=ip, how="live-fingerprint"
    )


def _ask(*answers: str):
    """Scripted ask(): pops answers in order, fails loudly if exhausted."""
    queue = list(answers)

    def _prompt(prompt: str, choices) -> str:
        assert queue, f"ask() exhausted; prompt was: {prompt!r}"
        return queue.pop(0)

    return _prompt


def _rows(*checks: PreflightCheck) -> list[PreflightCheck]:
    return list(checks)


# ── DETECT ───────────────────────────────────────────────────────────────────


def test_detect_found_renders_plain_language_label():
    det = _det("am1-s9")
    assert det.found and det.board_target == "am1-s9"
    lines = render_guide_plan_lines(build_dry_run_plan(det))
    assert any(line.strip().startswith("Found: Antminer S9") for line in lines)
    assert any("factory Bitmain firmware" in line for line in lines)


def test_detect_s19j_pro_found_line_is_plain():
    det = _det("am2-s19jpro-zynq", firmware="braiinsos")
    lines = render_guide_plan_lines(build_dry_run_plan(det))
    assert any("Found: Antminer S19j Pro" in line for line in lines)


def test_detect_unnamed_board_is_honest_not_found():
    det = guide_detect_from_observation("", firmware="unknown", target="192.0.2.9")
    assert det.found and not det.board_target
    plan = build_dry_run_plan(det)
    assert plan.outcome == OUTCOME_UNIDENTIFIED
    lines = render_guide_plan_lines(plan)
    assert any("could not name its exact control board" in line for line in lines)


def test_no_miner_refusal_lists_three_causes_with_fixes():
    det = no_miner_refusal("192.0.2.99")
    assert not det.found
    assert len(det.causes) == 3
    plan = build_guide_plan(det)
    assert plan.outcome == OUTCOME_NO_MINER
    lines = render_guide_plan_lines(plan)
    joined = "\n".join(lines)
    for cause, _fix in NO_MINER_CAUSES:
        assert cause in joined
    assert joined.count("Fix: ") == 3
    assert "dcent install --guide <miner-address>" in joined


def test_no_target_detection_does_not_claim_nothing_answered():
    det = no_target_detection()
    assert det.how == "no-target"
    lines = render_guide_plan_lines(build_guide_plan(det))
    joined = "\n".join(lines)
    assert "NO MINER ADDRESS YET" in joined
    assert "dcent scan" in joined
    assert "no miner answered" not in joined


# ── PICK: badges are derived, never hand-claimed ─────────────────────────────


def test_pick_am1_s9_stock_offers_certified_network_route():
    routes = guide_pick("am1-s9", "stock", target_ip="192.0.2.10")
    badges = [r.badge for r in routes]
    assert BADGE_CERTIFIED in badges
    certified = next(r for r in routes if r.badge == BADGE_CERTIFIED)
    assert certified.selectable
    assert certified.expected_filename == "DCENTOS_XIL1_S9_beta20260617.tar"
    assert "dcent install 192.0.2.10" in certified.execute_command


def test_pick_s19j_pro_braiins_first_install_is_not_yet_with_docs():
    routes = guide_pick("am2-s19jpro-zynq", "braiinsos", target_ip="192.0.2.11")
    not_yet = [r for r in routes if r.badge == BADGE_NOT_YET]
    assert not_yet, "S19j Pro XIL first install must never read as supported"
    first = not_yet[0]
    assert not first.selectable
    assert first.docs_link == "docs/guides/quickstart-s19j-pro.md"
    lines = render_guide_plan_lines(
        build_guide_plan(_det("am2-s19jpro-zynq", "braiinsos", ip="192.0.2.11"))
    )
    assert any(
        "Read more: docs/guides/quickstart-s19j-pro.md" in line for line in lines
    )


def test_pick_s19j_pro_dcentos_source_is_upgrade_path():
    routes = guide_pick("am2-s19jpro-zynq", "dcentos", target_ip="192.0.2.11")
    upgrades = [r for r in routes if r.badge == BADGE_UPGRADE]
    assert upgrades and upgrades[0].selectable
    assert "--source dcentos" in upgrades[0].execute_command


def test_pick_aliases_classifier_spelling_onto_catalog_board():
    # The live classifier says am2-s19jpro-zynq; the catalog row is am2-s19j.
    routes = guide_pick("am2-s19jpro-zynq", "braiinsos")
    assert routes, "alias canonicalization must find the catalog row"


def test_pick_sd_trial_present_only_when_matrix_admits_media():
    # am1-s9 matrix row: external media public_beta -> SD option present.
    assert any(r.badge == BADGE_SD_TRIAL for r in guide_pick("am1-s9", "stock"))
    # Base S19 currently admits a lab-only SD trial; persistent install stays denied.
    assert any(r.badge == BADGE_SD_TRIAL for r in guide_pick("am2-s19", "stock"))
    # Known S21 stock first-install is refused; this board has no external-media lane.
    assert not any(r.badge == BADGE_SD_TRIAL for r in guide_pick("am3-s21", "stock"))


def test_pick_lab_media_sd_option_is_labelled_experimental():
    # am2-s19j external media is lab_only — the title must say experimental.
    routes = guide_pick("am2-s19jpro-zynq", "braiinsos")
    sd = [r for r in routes if r.badge == BADGE_SD_TRIAL]
    assert sd and "experimental" in sd[0].title


def test_registry_sweep_no_selectable_route_without_admitted_verdict():
    """Badge honesty across EVERY generated matrix row (no silent C1 flips)."""
    from dcent_toolbox.core.dcentos_install_matrix import load_enablement_matrix

    allowed = {
        "install_allowed",
        "self_update_allowed",
        "sd_media_allowed",
        "target_driven",
        "risk_ack_required",
    }
    certified_boards = []
    for row in load_enablement_matrix():
        for route in guide_pick(row.board_target, "stock"):
            if route.selectable:
                assert route.verdict_state in allowed, (
                    f"{row.board_target}: selectable route carries "
                    f"non-admitted verdict {route.verdict_state!r}"
                )
            if route.badge == BADGE_NOT_YET:
                assert not route.selectable
            if route.badge == BADGE_CERTIFIED:
                certified_boards.append(row.board_target)
    # Mirrors board_desc.rs: first_install_supported=true ONLY on am1-s9.
    assert sorted(set(certified_boards)) == ["am1-s9"]


# ── PREFLIGHT translation + locked-firmware card ─────────────────────────────


def _locked_rows() -> list[PreflightCheck]:
    return _rows(
        PreflightCheck(
            "python_version", PreflightStatus.PASS,
            "Python 3.14 — meets the 3.9+ requirement.",
        ),
        PreflightCheck(
            "network_reachability", PreflightStatus.WARN,
            "192.0.2.10 answered on its web/API port(s) but NOT on SSH "
            "(port 22 closed or filtered).",
            guidance="`dcent unlock <ip> --plan` shows the plan that enables it.",
            detail="open=[80]; ssh_required=True",
            next_command="dcent unlock 192.0.2.10 --plan",
        ),
    )


def test_preflight_locked_firmware_card_translation():
    pf = translate_preflight(_locked_rows())
    assert pf.locked_card is not None
    card = pf.locked_card
    assert card.headline == "Your miner's firmware is locked."
    assert card.option_a.startswith("Unlock it and continue")
    assert card.option_b.startswith("Stop here.")
    # The plain row never says "SSH" without the door explanation.
    reach = next(i for i in pf.items if i.name == "network_reachability")
    assert "service door" in reach.plain
    assert "SSH" not in reach.plain


def test_preflight_pass_rows_stay_plain():
    pf = translate_preflight(
        _rows(
            PreflightCheck(
                "python_version", PreflightStatus.PASS, "Python 3.14 — meets the 3.9+ requirement."
            ),
            PreflightCheck(
                "network_reachability", PreflightStatus.PASS,
                "192.0.2.10 answered on port 22 (SSH) — the services an install needs are reachable.",
            ),
        )
    )
    assert pf.ok and pf.locked_card is None
    plains = [i.plain for i in pf.items]
    assert "This computer can run the installer." in plains
    assert "Your miner answered us — the connection is fine." in plains


def test_preflight_unreachable_translates_to_common_causes_hint():
    pf = translate_preflight(
        _rows(
            PreflightCheck(
                "network_reachability", PreflightStatus.FIX,
                "Nothing answered on 192.0.2.99 (tried ports 22, 80, 4028).",
                guidance="Most often this is the wrong IP…",
            )
        )
    )
    assert not pf.ok
    item = pf.items[0]
    assert "did not answer" in item.plain
    assert "three common causes" in item.plain


def test_locked_choice_b_stops_the_flow():
    det = _det("am1-s9")
    pf = translate_preflight(_locked_rows())
    plan = run_guide(
        _ask("1", "B", "install"), det, preflight=pf
    )
    assert plan.outcome == OUTCOME_STOPPED
    assert plan.preflight.locked_card.chosen == "B"
    lines = render_guide_plan_lines(plan)
    assert any("Nothing has been changed" in line for line in lines)


def test_preflight_fix_rows_block_before_backup():
    det = _det("am1-s9")
    plan = build_guide_plan(
        det,
        chosen_route=guide_pick("am1-s9", "stock")[0],
        preflight=translate_preflight(
            _rows(
                PreflightCheck(
                    "python_version", PreflightStatus.FIX,
                    "This computer runs Python 3.8; needs 3.9 or newer.",
                    guidance="Install Python 3.9+.",
                )
            )
        ),
    )
    assert plan.outcome == OUTCOME_PREFLIGHT_BLOCKED
    assert plan.backup is None  # never reaches the KEEP THIS card
    lines = render_guide_plan_lines(plan)
    assert any("NEEDS-FIXING" in line for line in lines)


# ── BACKUP / CONFIRM / POST-INSTALL cards ────────────────────────────────────


def test_backup_card_names_command_location_and_restore():
    route = guide_pick("am1-s9", "stock")[0]
    card = build_backup_card("192.0.2.10", route)
    assert card.needed
    joined = "\n".join(card.lines())
    assert "dcent backup save 192.0.2.10 --output-dir backups" in joined
    assert "dcent backup restore 192.0.2.10 --file" in joined
    assert "KEEP THIS CARD" in joined


def test_backup_card_sd_trial_says_no_backup_needed():
    routes = guide_pick("am1-s9", "stock")
    sd = next(r for r in routes if r.badge == BADGE_SD_TRIAL)
    card = build_backup_card("192.0.2.10", sd)
    assert not card.needed
    assert "changes nothing on the" in "\n".join(card.lines())


def test_confirm_card_plain_consequences_certified_route():
    det = _det("am1-s9")
    route = guide_pick("am1-s9", "stock")[0]
    card = build_confirm_card(det, route, build_backup_card(det.target, route))
    joined = "\n".join(card.summary_lines)
    assert "Here is exactly what will happen with Antminer S9:" in joined
    assert "restarts once" in joined
    assert "stays on its current firmware" in joined


def test_confirm_card_sd_route_says_nothing_changes():
    routes = guide_pick("am1-s9", "stock")
    sd = next(r for r in routes if r.badge == BADGE_SD_TRIAL)
    card = build_confirm_card(_det("am1-s9"), sd, build_backup_card("192.0.2.10", sd))
    joined = "\n".join(card.summary_lines)
    assert "NOTHING on the miner changes" in joined


def test_post_install_card_dashboard_verify_rollback():
    route = guide_pick("am1-s9", "stock")[0]
    card = build_post_install_card("192.0.2.10", route)
    joined = "\n".join(card.lines)
    assert "http://192.0.2.10" in joined
    assert "dcent verify 192.0.2.10" in joined
    assert "dcent install 192.0.2.10 --revert-to-stock" in joined
    assert "WITHIN 5 MINUTES" in joined


def test_post_install_card_sd_route_undo_is_remove_card():
    routes = guide_pick("am1-s9", "stock")
    sd = next(r for r in routes if r.badge == BADGE_SD_TRIAL)
    card = build_post_install_card("192.0.2.10", sd)
    joined = "\n".join(card.lines)
    assert "remove the SD card" in joined
    assert "--revert-to-stock" not in joined


# ── state machine: confirm ladder ────────────────────────────────────────────


def test_wrong_typed_word_does_not_execute():
    plan = run_guide(_ask("1", "yes please"), _det("am1-s9"))
    assert plan.outcome == OUTCOME_CONFIRM_REQUIRED
    assert plan.confirm is not None and not plan.confirm.typed_ok


def test_correct_typed_word_reaches_ready():
    plan = run_guide(_ask("1", CONFIRM_WORD), _det("am1-s9"))
    assert plan.outcome == OUTCOME_READY
    assert plan.state_reached == "POST-INSTALL"


def test_yes_flag_skips_typed_confirmation():
    plan = run_guide(_ask(), _det("am1-s9"), yes=True)
    assert plan.outcome == OUTCOME_READY
    assert plan.confirm.typed_ok


def test_run_guide_refuses_without_asking_when_nothing_selectable():
    # Known S21: stock first-install is refused and external media is denied.
    # The registered self-update-only route must refuse without a question.
    plan = run_guide(_ask(), _det("am3-s21", "stock"))
    assert plan.outcome == OUTCOME_NOT_SUPPORTED
    assert plan.chosen_route is not None and not plan.chosen_route.selectable


def test_run_guide_sd_choice_uses_sd_copy():
    routes = guide_pick("am1-s9", "stock")
    sd_index = next(
        i for i, r in enumerate(routes, start=1) if r.badge == BADGE_SD_TRIAL
    )
    plan = run_guide(_ask(str(sd_index), CONFIRM_WORD), _det("am1-s9"))
    assert plan.outcome == OUTCOME_READY
    assert plan.chosen_route.badge == BADGE_SD_TRIAL
    assert plan.backup is not None and not plan.backup.needed


# ── DRY-RUN posture ──────────────────────────────────────────────────────────


def test_dry_run_renders_every_step_without_asking():
    det = _det("am1-s9")
    plan = build_dry_run_plan(det)
    assert plan.outcome == OUTCOME_DRY_RUN
    assert plan.state_reached == "POST-INSTALL"
    lines = render_guide_plan_lines(plan)
    joined = "\n".join(lines)
    for step in ("STEP 1", "STEP 2", "STEP 3", "STEP 4", "STEP 5", "STEP 6"):
        assert step in joined
    assert "THIS WAS A PREVIEW" in joined
    assert plan.confirm is not None and not plan.confirm.typed_ok
    if plan.preflight is not None and plan.preflight.locked_card:
        assert plan.preflight.locked_card.chosen == ""  # never asked in preview


def test_dry_run_never_ready_and_names_expected_file():
    det = _det("am1-s9")
    plan = build_dry_run_plan(det)
    assert plan.outcome != OUTCOME_READY
    notes = "\n".join(plan.verbose_notes)
    assert "DCENTOS_XIL1_S9_beta20260617.tar" in notes


def test_dry_run_keeps_refusals():
    # S21 from stock (self-update only, no SD lane) stays a refusal in preview.
    plan = build_dry_run_plan(_det("am3-s21", "stock"))
    assert plan.outcome == OUTCOME_NOT_SUPPORTED
    # And the not-yet listing still points at docs, never at a command.
    lines = render_guide_plan_lines(plan)
    assert any("Read more:" in line for line in lines)


# ── fund link + donation posture on every render ─────────────────────────────


@pytest.mark.parametrize(
    "det",
    [
        _det("am1-s9"),
        _det("am2-s19jpro-zynq", "braiinsos"),
        no_miner_refusal("192.0.2.99"),
        no_target_detection(),
        guide_detect_from_observation("", firmware="unknown", target="192.0.2.9"),
    ],
    ids=["s9", "s19jpro", "no-miner", "no-target", "unnamed"],
)
def test_every_render_carries_fund_link_and_fee_posture(det):
    lines = render_guide_plan_lines(build_dry_run_plan(det))
    assert "https://d-central.tech/fund/" in "\n".join(lines)
    assert "0% fee" in "\n".join(lines)


# ── CLI wiring ───────────────────────────────────────────────────────────────


def _install_parser() -> argparse.ArgumentParser:
    from dcent_toolbox.cli.commands.install import register

    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers()
    register(sub)
    return parser


def test_install_parser_accepts_guide_flags():
    parser = _install_parser()
    args = parser.parse_args(["install", "--guide", "--dry-run"])
    assert args.guide is True
    args = parser.parse_args(["install", "--guide", "--verbose", "-y"])
    assert args.verbose is True and args.yes is True


def test_guide_dispatch_is_before_image_gate():
    # The --guide branch runs before --simple/--image in install.run(); pin
    # the ordering so a future refactor cannot silently orphan the wizard.
    import inspect

    from dcent_toolbox.cli.commands import install as install_mod

    src = inspect.getsource(install_mod.run)
    assert src.index('"guide"') < src.index('"simple"') < src.index('"image"')


# ── guards through the CLI handler ───────────────────────────────────────────


class _Args:
    def __init__(self, **kw):
        self.targets = kw.get("targets", [])
        self.verbose = kw.get("verbose", False)
        self.dry_run = kw.get("dry_run", False)
        self.plan = False
        self.firmware = kw.get("firmware")
        self.image = kw.get("image")
        self.yes = kw.get("yes", False)
        self.quiet = True
        self.output_format = "table"


class _Console:
    def print(self, *a, **k):  # noqa: ANN001 — test double
        pass


def _pinned_tar(tmp_path: Path, name: str) -> str:
    path = tmp_path / name
    path.write_bytes(b"test-bytes")
    return str(path)


def test_cli_wrong_model_pinned_file_refuses(monkeypatch, tmp_path):
    import dcent_toolbox.core.homer_guide as hg

    wrong = _pinned_tar(tmp_path, "DCENTOS_XIL3_S19jPro_beta20260617.tar")
    monkeypatch.setattr(
        hg,
        "_cli_detect",
        lambda ip, *, interactive: _det("am1-s9"),
    )
    args = _Args(targets=["192.0.2.10"], dry_run=True, firmware=wrong)
    handled = hg.handle_guide_flag(args, _Console(), "table")
    assert handled is True  # refused and fully handled — no fall-through


def test_cli_matching_pinned_file_does_not_refuse_in_guard(monkeypatch, tmp_path):
    import dcent_toolbox.core.homer_guide as hg

    right = _pinned_tar(tmp_path, "DCENTOS_XIL1_S9_beta20260617.tar")
    captured = {}

    def fake_emit(console, fmt, plan, *, verbose):
        captured["outcome"] = plan.outcome

    monkeypatch.setattr(hg, "_cli_detect", lambda ip, *, interactive: _det("am1-s9"))
    monkeypatch.setattr(hg, "_emit_plan", fake_emit)
    monkeypatch.setattr(
        hg, "_cli_preflight", lambda ip, det: None
    )
    args = _Args(targets=["192.0.2.10"], dry_run=True, firmware=right)
    handled = hg.handle_guide_flag(args, _Console(), "table")
    # The guard passes the right file through (verdict/refusal may still stop
    # it later, but never the wrong-model guard).
    assert captured.get("outcome") != OUTCOME_NOT_SUPPORTED


def test_cli_scripted_yes_with_admitted_file_falls_through(monkeypatch, tmp_path):
    """--yes scripted mode: admitted pairing + local file -> standard pipeline."""
    import dcent_toolbox.core.homer_guide as hg

    right = _pinned_tar(tmp_path, "DCENTOS_XIL1_S9_beta20260617.tar")
    monkeypatch.setattr(hg, "_cli_detect", lambda ip, *, interactive: _det("am1-s9"))
    monkeypatch.setattr(hg, "_cli_preflight", lambda ip, det: None)
    args = _Args(targets=["192.0.2.10"], yes=True, firmware=right)  # not dry-run
    monkeypatch.setattr(
        "dcent_toolbox.core.install_risk.stdin_is_interactive", lambda: False
    )
    handled = hg.handle_guide_flag(args, _Console(), "table")
    assert handled is False  # fall-through: standard pipeline owns execution
    assert args.firmware == right
    assert args.image is None


def test_cli_noninteractive_without_yes_never_falls_through(monkeypatch):
    import dcent_toolbox.core.homer_guide as hg

    monkeypatch.setattr(hg, "_cli_detect", lambda ip, *, interactive: _det("am1-s9"))
    monkeypatch.setattr(hg, "_cli_preflight", lambda ip, det: None)
    monkeypatch.setattr(
        "dcent_toolbox.core.install_risk.stdin_is_interactive", lambda: False
    )
    args = _Args(targets=["192.0.2.10"])
    handled = hg.handle_guide_flag(args, _Console(), "json")
    assert handled is True


def test_cli_live_detect_unreachable_is_no_miner_refusal(monkeypatch):
    import dcent_toolbox.core.homer_guide as hg

    def boom():
        raise OSError("no route to host")

    monkeypatch.setattr(
        "dcent_toolbox.core.detector.detect_firmware", lambda miner: boom()
    )
    det = hg._cli_detect("192.0.2.99", interactive=False)
    assert not det.found
    assert det.how == "live-fingerprint"


# ── Homer copy snapshots ─────────────────────────────────────────────────────


def test_snapshot_no_miner_causes():
    assert NO_MINER_CAUSES == (
        (
            "Your computer and the miner may be on different networks.",
            "Put them on the same network. If you are on Wi-Fi and the miner is on "
            "a wired connection, they may still be separated (guest network, VPN, "
            "or a router rule). Turn VPN off, then look for the miner with: "
            "dcent scan",
        ),
        (
            "The miner may still be starting up.",
            "A miner needs up to 2 minutes after power-on before it answers. "
            "Listen for the fans, wait two minutes, then try again.",
        ),
        (
            "Security software on your computer may be blocking the connection.",
            "Allow the 'dcent' app (or connections on ports 22, 80 and 4028) "
            "through your firewall, or ask someone to help with that one step.",
        ),
    )


def test_snapshot_locked_card_copy():
    card = LockedCard()
    assert card.headline == "Your miner's firmware is locked."
    assert card.body == (
        "Bitmain ships miners with the service door closed so only the web "
        "page can control them. That door (called SSH) is what the installer "
        "uses. Opening it does not change how the miner mines."
    )
    assert card.option_a == (
        "Unlock it and continue — about 10 minutes, and reversible (we make "
        "a backup first)"
    )
    assert card.option_b == "Stop here. Nothing has been changed."


def test_snapshot_confirm_word_and_card_headline():
    assert CONFIRM_WORD == "install"
    assert build_backup_card("192.0.2.10", guide_pick("am1-s9", "stock")[0]).headline == (
        "KEEP THIS CARD — your way back"
    )


def test_snapshot_full_s9_dry_run_render():
    """Byte-stable Homer walkthrough for the anchor flow (S9, stock, preview).

    Wave-13 attribution (homer-omniboard lane, 2026-10-15): the snapshot
    gained the STEP 1B omniboard block (control-board class from the
    generated atlas export + per-rail honest classifications from the
    enablement matrix). Every pre-existing line is byte-identical.
    """
    lines = render_guide_plan_lines(build_dry_run_plan(_det("am1-s9")))
    assert lines == [
    "DCENT_OS guided install",
    "",
    "STEP 1 — Find your miner",
    "  Found: Antminer S9 (by reading it over your network)",
    "  It is currently running: the factory Bitmain firmware",
    "",
    "STEP 1B — Your control board and its rails",
    "  Your miner's control board: the classic Bitmain control board (SD card + network installs)",
    "  Storage on this board: internal storage plus an SD card slot it can start from",
    "",
    "  The install rails for THIS exact board, honestly classified:",
    "  * Install over your network (writes the miner's own storage)",
    "      PUBLIC_BETA: public beta — admitted for customers",
    "      next: dcent install <miner-address> --guide",
    "      No signed image is published for any model yet — the wizard never downloads; you bring the file.",
    "  * Try DCENT_OS from an SD/removable card (nothing on the miner changes)",
    "      PUBLIC_BETA: public beta — admitted for customers",
    "      next: dcent sdcard guide   # then: dcent sdcard install --board-target am1-s9 --payload <image> --device <card> --dry-run",
    "      No signed image is published for any model yet — the wizard never downloads; you bring the file.",
    "  - The way back (recovery, if an install ever goes wrong)",
    "      NOT_IMPLEMENTED: designed/staged but not built yet",
    "",
    "  Media prep for this class: an SD card — write the board's trial image with 'dcent sdcard install --board-target <your-board> --payload <image> --device <card>' (dry-run it first). The network rail needs no media: it sends the install package over your LAN.",
    "  After any install: dcent verify <miner-address>",
    "  Name the exact board any time: dcent fingerprint <miner-address>",
    "  Class runbook (exact steps + what-good-looks-like): the control-board page for your miner's class, linked from the DCENT_OS install guide",
    "",
    "STEP 2 — Your choices for this miner",
    "  * 1) Install DCENT_OS over your network (recommended)",
    "     Certified — The fully supported route for this miner: we send DCENT_OS to it over your network, check it, and it restarts into DCENT_OS.",
    "     Firmware file this route expects: DCENTOS_XIL1_S9_beta20260617.tar",
    "  * 2) Try DCENT_OS from an SD card first",
    "     Try from SD (nothing installed) — Write a card, put it in the miner, and DCENT_OS runs from the card. Nothing on the miner is changed — power off, remove the card, and everything is exactly as before.",
    "",
    "  You chose: Install DCENT_OS over your network (recommended)",
    "",
    "STEP 3 — Before-we-start checks",
    "  Not run in this preview — they run (read-only) when you start for real, and every finding is explained before anything happens.",
    "",
    "STEP 4 — Your safety copy",
    "  KEEP THIS CARD — your way back",
    "    Save your miner's current settings:",
    "        dcent backup save 192.0.2.10 --output-dir backups",
    "    The copy lands here: backups/ (a folder next to where you run the command)",
    "    Put everything back later with:",
    "        dcent backup restore 192.0.2.10 --file backups/<your-backup-file>.json",
    "    The installer also makes its own safety copy before it starts.",
    "",
    "STEP 5 — The go-ahead",
    "  Here is exactly what will happen with Antminer S9:",
    "    1. We save its current settings (the KEEP THIS card).",
    "    2. We send DCENT_OS to it over your network — about 10 minutes, and it restarts once.",
    "    3. Its web page changes to the DCENT_OS dashboard. Your pools and settings are kept.",
    "  If anything fails, the miner stays on its current firmware and we tell you exactly why.",
    "",
    "STEP 6 — After the install",
    "  WHAT YOU SHOULD SEE WITHIN 5 MINUTES",
    "    1. The miner restarts once and comes back (its address stays the same).",
    "    2. Open  http://192.0.2.10  in your browser — the DCENT_OS dashboard appears (dark screen, one big hashrate number).",
    "    3. Fans may blow loudly for a minute, then settle down.",
    "    4. If the web page still looks old after 5 minutes, do not retry the install — run the check below and read what it says.",
    "  Check it worked:   dcent verify 192.0.2.10",
    "  GOING BACK (the honest way back):",
    "    Put it back on its previous firmware:  dcent install 192.0.2.10 --revert-to-stock",
    "    Restore the settings copy with the KEEP THIS card command.",
    "",
    "THIS WAS A PREVIEW (dry run): the full plan above, zero changes. Nothing on your miner or this computer was changed.",
    "",
    "note: To run it for real you also need the firmware file (DCENTOS_XIL1_S9_beta20260617.tar) next to this command, then: dcent install --guide 192.0.2.10 -f <that file> --yes",
    "",
    "DCENT_OS is 0% fee by default — no mandatory fee, ever. Donation is opt-in (1-5%, time-sliced, always visible).",
    "Support the work: https://d-central.tech/fund/"
]
# ── banned jargon scan (the reading-level contract) ──────────────────────────

#: Terms a Homer-facing sentence must never contain unexplained. Technical
#: detail rides behind --verbose by design and is NOT scanned.
BANNED_JARGON = (
    "sysupgrade",
    "nand",
    "ubi",
    "mtd",
    "fw_setenv",
    "fw_printenv",
    "dspic",
    "eeprom",
    "capsule",
    "rootfs",
    "board_target",
    "proof_ladder",
    "amlogic",
    "zynq",
    "xilinx",
    "beaglebone",
    "cv1835",
    "hashboard",
    "preflight",
)


def _homer_visible_text(plan) -> str:
    lines = render_guide_plan_lines(plan)  # non-verbose = what Homer reads
    for route in plan.routes:
        lines += [route.title, route.description]
    if plan.backup is not None:
        lines += list(plan.backup.lines())
    if plan.confirm is not None:
        lines += list(plan.confirm.summary_lines)
    if plan.post_install is not None:
        lines += list(plan.post_install.lines)
    if plan.preflight is not None:
        lines += [item.plain for item in plan.preflight.items]
        if plan.preflight.locked_card is not None:
            card = plan.preflight.locked_card
            lines += [card.headline, card.body, card.option_a, card.option_b]
    return "\n".join(lines).lower()


@pytest.mark.parametrize(
    "det",
    [
        _det("am1-s9"),
        _det("am1-s9", firmware="dcentos"),
        _det("am2-s19jpro-zynq", "braiinsos"),
        no_miner_refusal("192.0.2.99"),
        no_target_detection(),
    ],
    ids=["s9-stock", "s9-dcentos", "s19jpro-braiins", "no-miner", "no-target"],
)
def test_homer_copy_contains_no_unexplained_jargon(det):
    from dcent_toolbox.core.homer_guide import translate_preflight as _tp

    plan = build_dry_run_plan(det)
    text = _homer_visible_text(plan)
    for term in BANNED_JARGON:
        assert term not in text, f"Homer-facing copy leaks jargon: {term!r}"


def test_homer_copy_with_preflight_rows_stays_clean():
    det = _det("am1-s9")
    plan = build_dry_run_plan(
        det, preflight=translate_preflight(_locked_rows())
    )
    text = _homer_visible_text(plan)
    for term in BANNED_JARGON:
        assert term not in text, f"Homer-facing copy leaks jargon: {term!r}"
    # "SSH" is allowed ONLY in the locked card where it is explained.
    ssh_lines = [
        line for line in text.splitlines() if "ssh" in line.lower()
    ]
    for line in ssh_lines:
        assert "called ssh" in line or "service door" in line, (
            f"unexplained SSH mention: {line!r}"
        )




def test_verbose_shows_technical_detail_plain_hides_it():
    det = _det("am1-s9")
    pf = translate_preflight(_locked_rows())
    plan = build_dry_run_plan(det, preflight=pf)
    plain = "\n".join(render_guide_plan_lines(plan))
    verbose = "\n".join(render_guide_plan_lines(plan, verbose=True))
    assert "detail:" not in plain
    assert "detail:" in verbose
    assert "dcent unlock 192.0.2.10 --plan" in verbose


# Route-specific remote-unlock decisions: offline authored controls only.
@pytest.mark.parametrize("board", ["am1-s9", "am2-s19jpro-zynq", "am3-bb-s19jpro"])
def test_sd_trial_pure_plan_retains_declined_remote_unlock_without_stopping(board):
    sd = next(r for r in guide_pick(board, "stock") if r.badge == BADGE_SD_TRIAL)
    pf = translate_preflight(_locked_rows())
    plan = build_guide_plan(
        _det(board), chosen_route=sd, preflight=pf, locked_choice="B"
    )
    assert plan.outcome == OUTCOME_CONFIRM_REQUIRED
    assert plan.confirm is None
    assert not plan.backup.needed
    assert plan.preflight.locked_card.chosen == "B"
    assert plan.preflight.items == pf.items
    assert plan.chosen_route == sd and sd.selectable


@pytest.mark.parametrize("board", ["am2-s19jpro-zynq", "am3-bb-s19jpro"])
def test_sd_trial_does_not_ask_remote_unlock_but_still_asks_confirmation(board):
    routes = guide_pick(board, "stock")
    selectable = [r for r in routes if r.selectable]
    sd_index = next(i for i, r in enumerate(selectable, 1) if r.badge == BADGE_SD_TRIAL)
    calls = []

    def confirm_only(prompt, choices):
        calls.append((prompt, choices))
        assert not choices and "Type" in prompt
        return CONFIRM_WORD

    plan = run_guide(
        confirm_only, _det(board), routes=routes, route_choice=sd_index,
        preflight=translate_preflight(_locked_rows()),
    )
    assert len(calls) == 1
    assert plan.outcome == OUTCOME_READY and plan.confirm.typed_ok
    assert plan.preflight.locked_card is not None
    assert plan.preflight.locked_card.chosen == ""
    assert plan.chosen_route.badge == BADGE_SD_TRIAL


@pytest.mark.parametrize("answer", ["2", "B", "", "invalid", "0", "3"])
def test_remote_unlock_decline_or_invalid_answer_stops(answer):
    routes = guide_pick("am1-s9", "stock")
    remote_index = next(i for i, r in enumerate([r for r in routes if r.selectable], 1)
                        if r.badge != BADGE_SD_TRIAL)
    plan = run_guide(
        _ask(answer, CONFIRM_WORD), _det("am1-s9"), routes=routes,
        route_choice=remote_index, preflight=translate_preflight(_locked_rows()),
    )
    assert plan.outcome == OUTCOME_STOPPED
    assert plan.preflight.locked_card.chosen == "B"


@pytest.mark.parametrize("answer", ["1", "A"])
def test_remote_unlock_numeric_or_label_accept_preserves_normal_confirmation(answer):
    routes = guide_pick("am1-s9", "stock")
    remote_index = next(i for i, r in enumerate([r for r in routes if r.selectable], 1)
                        if r.badge != BADGE_SD_TRIAL)
    plan = run_guide(
        _ask(answer, CONFIRM_WORD), _det("am1-s9"), routes=routes,
        route_choice=remote_index, preflight=translate_preflight(_locked_rows()),
    )
    assert plan.outcome == OUTCOME_READY and plan.confirm.typed_ok
    assert plan.preflight.locked_card.chosen == "A"


@pytest.mark.parametrize("raw, expected", [("1", "1"), ("2", "2"), ("", "2"), ("invalid", "2")])
def test_real_numbered_unlock_adapter_defaults_to_stop_without_input(monkeypatch, raw, expected):
    from rich.prompt import Prompt
    from dcent_toolbox.core import homer_guide as hg

    seen = []

    def fake_prompt(*args, **kwargs):
        seen.append(kwargs)
        return raw

    monkeypatch.setattr(Prompt, "ask", fake_prompt)
    assert hg._cli_ask("Authored unlock menu", ["A", "B"]) == expected
    assert seen[0]["default"] == "2"


@pytest.mark.parametrize("fix_name", ["python_version", "model_support"])
def test_sd_choice_does_not_bypass_real_preflight_fix(fix_name):
    sd = next(r for r in guide_pick("am1-s9", "stock") if r.badge == BADGE_SD_TRIAL)
    checks = _locked_rows() + [PreflightCheck(fix_name, PreflightStatus.FIX, "Authored refusal")]
    plan = build_guide_plan(
        _det("am1-s9"), chosen_route=sd, locked_choice="B",
        preflight=translate_preflight(checks),
    )
    assert plan.outcome == OUTCOME_PREFLIGHT_BLOCKED
    assert plan.backup is None and plan.confirm is None
    assert plan.preflight.locked_card is not None


def test_sd_fix_does_not_create_route_for_denied_board():
    routes = guide_pick("am3-s21", "stock")
    assert not any(r.badge == BADGE_SD_TRIAL for r in routes)
    plan = run_guide(_ask(), _det("am3-s21", "stock"), routes=routes,
                     preflight=translate_preflight(_locked_rows()))
    assert plan.outcome == OUTCOME_NOT_SUPPORTED


def test_sd_guide_without_image_never_hands_off_to_installer(monkeypatch):
    from dcent_toolbox.core import homer_guide as hg

    sd = next(r for r in guide_pick("am1-s9", "stock") if r.badge == BADGE_SD_TRIAL)
    captured = []
    monkeypatch.setattr(hg, "_cli_detect", lambda ip, *, interactive: _det("am1-s9"))
    monkeypatch.setattr(hg, "_cli_preflight", lambda ip, det: translate_preflight(_locked_rows()))
    monkeypatch.setattr(hg, "guide_pick", lambda *args, **kwargs: (sd,))
    monkeypatch.setattr(hg, "_emit_plan", lambda console, fmt, plan, **kwargs: captured.append(plan))
    args = _Args(targets=["192.0.2.10"], dry_run=True, firmware=None, image=None)
    assert hg.handle_guide_flag(args, _Console(), "table") is True
    assert args.firmware is None and args.image is None
    assert captured[0].chosen_route == sd
    assert captured[0].outcome == OUTCOME_DRY_RUN


def test_sd_render_keeps_observed_status_without_remote_unlock_menu():
    sd = next(r for r in guide_pick("am1-s9", "stock") if r.badge == BADGE_SD_TRIAL)
    pf = translate_preflight(_locked_rows())
    plan = build_guide_plan(_det("am1-s9"), chosen_route=sd, preflight=pf, locked_choice="B")
    text = "\n".join(render_guide_plan_lines(plan))
    assert "does not run the remote SSH-unlock step" in text
    assert "board-specific SD boot" in text
    assert "A) Unlock it and continue" not in text
    assert plan.to_dict()["preflight"]["locked_card"]["chosen"] == "B"
    assert plan.preflight.items == pf.items


@pytest.mark.parametrize("answer", ["2", "invalid"])
def test_pure_remote_plan_honors_numbered_decline_and_refuses_invalid(answer):
    route = next(r for r in guide_pick("am1-s9", "stock")
                 if r.selectable and r.badge != BADGE_SD_TRIAL)
    plan = build_guide_plan(
        _det("am1-s9"), chosen_route=route,
        preflight=translate_preflight(_locked_rows()), locked_choice=answer,
    )
    assert plan.outcome == OUTCOME_STOPPED
    assert plan.preflight.locked_card.chosen == "B"


# Existing exact AML identities and actual live-detection projection (no I/O).
def _detected_aml_guide_result(monkeypatch, board, firmware, *, confirmed=True):
    from dcent_toolbox.core import detector, homer_guide as hg
    from dcent_toolbox.core.miner import Miner

    miner = Miner(ip="192.0.2.10", model="Authored exact-controller fixture")
    miner.platform.board_target = board
    miner.platform.board_family = "amlogic"
    miner.firmware = firmware
    miner.confirmed_miner = confirmed
    calls = []

    async def detect(probe):
        assert isinstance(probe, Miner) and probe.ip == miner.ip
        calls.append(probe.ip)
        return miner

    monkeypatch.setattr(detector, "detect_firmware", detect)
    result = hg._cli_detect(miner.ip, interactive=False)
    assert calls == [miner.ip]
    return result


@pytest.mark.parametrize("board, canonical", [
    ("amlogic-s21", "am3-s21"), ("amlogic-s21pro", "am3-s21pro"),
])
@pytest.mark.parametrize("source_kind", ["enum", "string"])
def test_actual_cli_aml_detection_preserves_source_and_existing_self_update(
    monkeypatch, board, canonical, source_kind,
):
    from dcent_toolbox.core.miner import FirmwareType

    source = FirmwareType.DCENTOS if source_kind == "enum" else "dcentos"
    detection = _detected_aml_guide_result(monkeypatch, board, source)
    assert detection.found and detection.board_target == board
    assert detection.firmware == "dcentos"
    routes = guide_pick(detection.board_target, detection.firmware, target_ip=detection.target)
    updates = [r for r in routes if r.badge == BADGE_UPGRADE]
    assert len(updates) == 1 and updates[0].selectable
    assert updates[0].board_target == canonical
    assert updates[0].verdict_state == "self_update_allowed"
    assert "--source dcentos" in updates[0].execute_command
    assert not any(r.badge == BADGE_SD_TRIAL for r in routes)


@pytest.mark.parametrize("board, canonical", [
    ("amlogic-s21", "am3-s21"), ("amlogic-s21pro", "am3-s21pro"),
])
@pytest.mark.parametrize("source", ["dcentos", "stock", "braiinsos"])
def test_exact_aml_guide_aliases_preserve_existing_canonical_verdict(board, canonical, source):
    actual = guide_pick(board, source, target_ip="192.0.2.10")
    assert actual == guide_pick(canonical, source, target_ip="192.0.2.10")
    assert actual and all(r.board_target == canonical for r in actual)
    if source == "dcentos":
        assert any(r.badge == BADGE_UPGRADE and r.selectable for r in actual)
    else:
        assert all(not r.selectable for r in actual)


@pytest.mark.parametrize("source_kind", ["enum", "string", "none"])
def test_actual_cli_unconfirmed_unknown_source_is_not_manufactured_as_known(monkeypatch, source_kind):
    from dcent_toolbox.core.miner import FirmwareType

    source = {"enum": FirmwareType.UNKNOWN, "string": "unknown", "none": None}[source_kind]
    detection = _detected_aml_guide_result(monkeypatch, "amlogic-s21", source, confirmed=False)
    assert not detection.found


def test_actual_cli_confirmed_unknown_source_stays_unknown_and_does_not_unlock_update(monkeypatch):
    from dcent_toolbox.core.miner import FirmwareType

    detection = _detected_aml_guide_result(monkeypatch, "amlogic-s21pro", FirmwareType.UNKNOWN)
    assert detection.found and detection.firmware == "unknown"
    assert all(not r.selectable for r in guide_pick(detection.board_target, detection.firmware))


@pytest.mark.parametrize("board", [
    "amlogic-s21xp", "amlogic-s21pro-plus", "cv1835-s21pro", "future-s23", "amlogic-s23",
])
def test_exact_aml_guide_aliases_do_not_admit_other_products_or_controllers(board):
    assert guide_pick(board, "dcentos") == ()


# Further exact live classifier aliases with already-admitted canonical routes.
@pytest.mark.parametrize("board, canonical, expected_badge", [
    ("am2-s17", "am2-s17p", BADGE_SD_TRIAL),
    ("amlogic-s19jproplus", "am3-s19jproplus", BADGE_UPGRADE),
])
@pytest.mark.parametrize("source", ["stock", "braiinsos", "dcentos"])
def test_existing_s17_and_s19jplus_aliases_preserve_canonical_verdict(
    board, canonical, expected_badge, source,
):
    actual = guide_pick(board, source, target_ip="192.0.2.10")
    assert actual == guide_pick(canonical, source, target_ip="192.0.2.10")
    assert actual and all(route.board_target == canonical for route in actual)
    if board == "am2-s17":
        assert all(route.badge == BADGE_SD_TRIAL and route.selectable for route in actual)
        assert any("experimental" in route.title for route in actual)
    elif source == "dcentos":
        assert len(actual) == 1 and actual[0].badge == expected_badge and actual[0].selectable
        assert actual[0].verdict_state == "self_update_allowed"
        assert "--source dcentos" in actual[0].execute_command
    else:
        assert all(not route.selectable for route in actual)
        assert not any(route.badge == BADGE_SD_TRIAL for route in actual)


@pytest.mark.parametrize("board, family, canonical, expected_badge", [
    ("am2-s17", "am2", "am2-s17p", BADGE_SD_TRIAL),
    ("amlogic-s19jproplus", "amlogic", "am3-s19jproplus", BADGE_UPGRADE),
])
def test_live_exact_classifier_projection_reaches_existing_canonical_route(
    monkeypatch, board, family, canonical, expected_badge,
):
    from dcent_toolbox.core import detector, homer_guide as hg
    from dcent_toolbox.core.miner import FirmwareType, Miner

    miner = Miner(ip="192.0.2.10", model="Authored exact-controller fixture")
    miner.platform.board_target = board
    miner.platform.board_family = family
    miner.firmware = FirmwareType.DCENTOS
    miner.confirmed_miner = True
    calls = []

    async def detect(probe):
        assert isinstance(probe, Miner) and probe.ip == miner.ip
        calls.append(probe.ip)
        return miner

    monkeypatch.setattr(detector, "detect_firmware", detect)
    detection = hg._cli_detect(miner.ip, interactive=False)
    assert calls == [miner.ip]
    assert detection.board_target == board and detection.firmware == "dcentos"
    routes = guide_pick(detection.board_target, detection.firmware, target_ip=detection.target)
    assert routes and all(route.board_target == canonical for route in routes)
    assert any(route.selectable and route.badge == expected_badge for route in routes)


@pytest.mark.parametrize("board", ["am2-s17plus", "am2-s17e", "am2-t17", "am2-t17e"])
def test_s17_alias_does_not_collapse_existing_sibling_target_identity(board):
    from dcent_toolbox.core import homer_guide as hg

    assert hg._canonical_board(board) == board
    routes = guide_pick(board, "stock")
    assert all(route.board_target == board for route in routes)
    assert not any(route.board_target == "am2-s17p" for route in routes)


@pytest.mark.parametrize("board", [
    "am2-s17p-future", "amlogic-s19jproplus-future", "cv1835-s19jproplus", "amlogic-s19jxp",
])
def test_new_exact_joins_do_not_admit_substrings_other_products_or_controllers(board):
    assert guide_pick(board, "dcentos") == ()
