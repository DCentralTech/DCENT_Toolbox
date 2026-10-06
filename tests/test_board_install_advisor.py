# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the per-family SSH-access + DCENT_OS install advisor.

Pins the honesty locks (plan-only, CV denial, no invented routes), the
swap-table consistency gate, and the CLI surface. No network, no fixtures.
"""

from __future__ import annotations

import argparse
import csv
import io
import json

import pytest

from dcent_toolbox.core import board_install_advisor as advisor
from dcent_toolbox.core.route_registry import list_routes
from dcent_toolbox.cli.commands import board_advisor as cli


@pytest.fixture(scope="module")
def full_report():
    return advisor.build_advisor_report()


@pytest.fixture(scope="module")
def playbooks(full_report):
    return {book["family"]: book for book in full_report["families"]}


# --- family coverage + honesty locks --------------------------------------


def test_advisor_covers_exactly_the_four_antminer_board_families(full_report):
    assert [book["family"] for book in full_report["families"]] == [
        "xil",
        "bb",
        "aml",
        "cv",
    ]


def test_report_is_offline_and_plan_only(full_report):
    assert full_report["device_contact"] == "none"
    assert full_report["advisor_authorizes_execution"] is False
    assert full_report["advisor_emits_execution_commands"] is False
    assert full_report["plan_only"] is True


def test_swap_table_is_consistent_with_enablement_matrix(full_report):
    assert full_report["swap_table_consistent"] is True
    assert full_report["swap_table_problems"] == []
    assert advisor.validate_swap_table() == []


def test_every_ladder_plan_command_is_plan_only(playbooks):
    for book in playbooks.values():
        for step in book["ssh_access_ladder"]:
            command = step["plan_command"]
            assert "--yes" not in command, (book["family"], step["name"], command)
            assert "--live-burn" not in command, (book["family"], step["name"])
            assert not command.startswith("dcent flash <ip> -f")


def test_every_blocked_lane_names_a_workaround(playbooks):
    for book in playbooks.values():
        assert book["blocked_lanes"], book["family"]
        for lane in book["blocked_lanes"]:
            assert lane["reason"].strip()
            assert lane["workaround"].strip()


# --- CV honesty: structurally denied, swap is the workaround ---------------


def test_cv_has_no_install_routes_and_no_authorized_targets(playbooks):
    cv = playbooks["cv"]
    assert cv["install_paths"] == []
    assert cv["install_authorized_targets"] == []
    assert all(
        row["install_authorization"] == "denied"
        for row in cv["dcentos_package_targets"]
    )


def test_cv_ladder_states_no_direct_path_and_offers_swap(playbooks):
    """Challenge correction 2026-08-14: the blanket 'blocked for anyone'
    step is retired — the ladder now leads with the desk-proven userspace
    rail (third-party-published, DCENT re_pending) and still offers the
    board swap as the TODAY workaround."""
    cv = playbooks["cv"]
    kinds = [step["kind"] for step in cv["ssh_access_ladder"]]
    assert advisor.KIND_NOT_AVAILABLE not in kinds
    first = cv["ssh_access_ladder"][0]
    assert first["kind"] == advisor.KIND_SOFTWARE
    assert first["state"] == advisor.STATE_THIRD_PARTY_PUBLISHED
    assert "daemonc" in first["notes"]
    swap_steps = [s for s in cv["ssh_access_ladder"] if "swap" in s["name"].lower()]
    assert swap_steps, "CV playbook must offer the control-board swap workaround"


def test_cv_sd2nand_correction_2026_08_14(playbooks):
    """The 'no SD lane, ever / no software path for anyone' framing is
    retired: the Bitmain-signed sd2nand recovery rail and the vendor-proven
    pre-lock overlay install lane must be stated; DCENT denial stays."""

    cv = playbooks["cv"]
    joined = " ".join(
        step["name"] + " " + step["notes"] for step in cv["ssh_access_ladder"]
    )
    assert "sd2nand" in joined
    assert "no SD lane" not in joined.replace("never boots an unsigned SD image", "")
    assert "no software path for anyone" not in joined
    published = [
        step
        for step in cv["ssh_access_ladder"]
        if step["state"] == advisor.STATE_THIRD_PARTY_PUBLISHED
    ]
    assert published and any("sd2nand" in s["name"] for s in published)
    lane = cv["blocked_lanes"][0]
    assert "CORRECTED 2026-08-14" in lane["reason"]
    # The DCENT denial itself must stay honest.
    assert "no CV1835 build target" in lane["reason"]


def test_cv_swap_options_rank_installable_alternatives_first(playbooks):
    options = playbooks["cv"]["swap_options"]
    by_target = {o["board_target"]: o for o in options}
    assert by_target["am2-s19j"]["install_authorization"] == "public_beta"
    assert by_target["am3-bb-s19jpro"]["install_authorization"] == "lab_only"
    assert by_target["am3-s19jpro-aml"]["install_authorization"] == "lab_only"
    assert by_target["cv1835-s19jpro"]["install_authorization"] == "denied"
    assert options[0]["dcentos_installable"] is True
    assert not options[-1]["dcentos_installable"]


def test_s19k_persistent_lane_remains_lab_only_and_non_public(playbooks):
    aml = playbooks[advisor.FAMILY_AML]
    swaps = {
        row["board_target"]: row
        for row in advisor.control_board_swap_options("am3-s19k")
    }
    assert swaps["am3-s19k"]["install_authorization"] == "lab_only"
    assert swaps["am3-s19k"]["dcentos_installable"] is True
    assert "am3-s19k" in aml["install_authorized_targets"]
    package = {
        row["board_target"]: row for row in aml["dcentos_package_targets"]
    }["am3-s19k"]
    assert package["persistent_update_allowed"] is True
    assert package["public_beta_install"] is False
    assert package["external_media_write_allowed"] is False


# --- install paths join the real route registry (no drift) ----------------


def test_install_paths_come_from_the_real_route_registry(full_report):
    registry_ids = {route.route_id for route in list_routes()}
    for book in full_report["families"]:
        for route in book["install_paths"]:
            assert route["route_id"] in registry_ids, (
                book["family"],
                route["route_id"],
            )


def test_route_families_never_leak_across_playbooks(full_report):
    fact_families = advisor._FACT_FAMILIES
    # Rebuild the join independently from the registry to catch filter drift.
    registry_by_family: dict[str, set[str]] = {}
    for route in list_routes():
        for family, allowed in fact_families.items():
            if route.board_family in allowed:
                registry_by_family.setdefault(family, set()).add(route.route_id)
    for book in full_report["families"]:
        shown = {route["route_id"] for route in book["install_paths"]}
        assert shown == registry_by_family.get(book["family"], set()), book["family"]


def test_xil_playbook_includes_supported_am1_and_persistent_am2_lanes(playbooks):
    xil = playbooks["xil"]
    route_ids = {route["route_id"] for route in xil["install_paths"]}
    assert "stock-am1-s9-stock_phase1" in route_ids
    assert "braiinsos-am1-s9-ubi_replace" in route_ids
    assert "dcentos-am2-s19jpro-zynq-persistent-lab" in route_ids
    assert xil["install_authorized_targets"] == [
        # 2026-09-10 native-media journeys: the S17/T17 family SD recovery
        # rails and the exact C43 am1 SD rows (S9 SE / S9k / S15 / T15)
        # joined the external-media-authorized set alongside the
        # historical five persistent/runtime lanes.
        "am1-s15",
        "am1-s9",
        "am1-s9i",
        "am1-s9j",
        "am1-s9k",
        "am1-s9se",
        "am1-t15",
        "am2-s17e",
        "am2-s17p",
        "am2-s17plus",
        "am2-s19j",
        "am2-s19pro",
        "am2-t17",
        "am2-t17e",
        "am2-t17plus",
    ]
    packages = {row["board_target"]: row for row in xil["dcentos_package_targets"]}
    for target in ("am1-s9i", "am1-s9j"):
        assert packages[target]["install_authorization"] == "denied"
        assert packages[target]["persistent_update_allowed"] is False
        assert packages[target]["external_media_write_allowed"] is True


def test_aml_playbook_includes_rootfs_window_routes(playbooks):
    aml = playbooks["aml"]
    route_ids = {route["route_id"] for route in aml["install_paths"]}
    assert "stock-amlogic-stock-rootfs_window_lab" not in route_ids
    assert "amlogic-s21-stock-rootfs_window_lab" in route_ids
    assert "amlogic-s19k-stock-rootfs_window_lab" in route_ids
    assert "amlogic-vnish-rootfs_window_lab" in route_ids


def test_bb_playbook_lists_sd_first_routes(playbooks):
    bb = playbooks["bb"]
    route_ids = {route["route_id"] for route in bb["install_paths"]}
    assert "stock-am3-bb-sd_first_boot" in route_ids
    assert "luxos-am3-bb-uninstall-then-stock-sd_first_boot" in route_ids


# --- access-ladder content pins (the workaround map) -----------------------


def test_xil_ladder_pins_sd_rail_and_uart_workarounds(playbooks):
    names = " ".join(step["name"] for step in playbooks["xil"]["ssh_access_ladder"])
    assert "SD-card boot rail" in names
    assert "U-Boot UART console" in names
    assert "Web signature-bypass cascade" in names


def test_bb_ladder_pins_ssh_state_and_22322_privesc(playbooks):
    bb = playbooks["bb"]
    assert "miner:miner" in bb["stock_ssh_state"]
    names = " ".join(step["name"] for step in bb["ssh_access_ladder"])
    assert "22322" in names


def test_aml_ladder_pins_lock_windows(playbooks):
    names = " ".join(step["name"] for step in playbooks["aml"]["ssh_access_ladder"])
    assert "USB-OTG downgrade" in names
    assert "Sept-2025+" in names
    assert "Pre-Mar-2024" in names


def test_aml_post_sept2025_direct_install_is_third_party_published(playbooks):
    """2026-08-14 correction: the industry-wide-block claim is retired.

    the reference vendor's FAQ lists stock 'newer than September 2025' as reference-installer-
    installable; the advisor must carry that as a third-party-published
    (DCENT-unconfirmed) software step, never as a DCENT capability, and
    'blocked-for-anyone' must remain scoped to the recovery rail only.
    """

    aml = playbooks["aml"]
    by_state = {}
    for step in aml["ssh_access_ladder"]:
        by_state.setdefault(step["state"], []).append(step)

    published = by_state.get(advisor.STATE_THIRD_PARTY_PUBLISHED, [])
    assert published, "AML ladder must carry the third-party-published post-Sept-2025 install steps"
    joined = " ".join(step["name"] + " " + step["notes"] for step in published)
    assert "newer than September 2025" in joined
    assert any("official" in step["name"].lower() for step in published), (
        "the vendor-documented official-upgrade escape for the locked window must be present"
    )

    blocked = by_state.get(advisor.STATE_BLOCKED_ANYONE, [])
    assert blocked, "the recovery-rail wall must stay honestly blocked"
    for step in blocked:
        assert "recovery" in step["name"].lower(), (
            "blocked-for-anyone on AML may only describe the microSD/OTG recovery rail"
        )
        assert "no software path exists" not in step["notes"]


# --- model + board-target selectors ----------------------------------------


def test_model_lookup_never_unique_picks_a_multi_board_model():
    rows = advisor.advisor_families_for_model("S19j Pro")
    targets = {row["board_target"] for row in rows}
    assert targets == {"am2-s19j", "am3-bb-s19jpro", "am3-s19jpro-aml", "cv1835-s19jpro"}
    assert all(row["ambiguous_model"] is True for row in rows)
    assert {row["family"] for row in rows} == {"xil", "bb", "aml", "cv"}


def test_single_board_model_is_not_flagged_ambiguous():
    rows = advisor.advisor_families_for_model("S9")
    assert [row["board_target"] for row in rows] == ["am1-s9"]
    assert rows[0]["ambiguous_model"] is False
    assert rows[0]["install_authorization"] == "public_beta"


def test_t21_model_lookup_includes_xilinx_recovery_only_variant():
    rows = advisor.advisor_families_for_model("T21")
    by_target = {row["board_target"]: row for row in rows}

    assert set(by_target) == {"am3-t21", "t21-xil", "cv1835-t21"}
    assert by_target["t21-xil"]["family"] == "xil"
    assert by_target["t21-xil"]["install_authorization"] == "recovery_only"
    assert by_target["t21-xil"]["dcentos_installable"] is False


def test_unknown_family_is_refused():
    with pytest.raises(ValueError, match="unknown board family"):
        advisor.build_advisor_report(families=["bogus"])


def test_unknown_board_target_is_refused():
    with pytest.raises(ValueError, match="unknown board target"):
        advisor.advisor_report_for_board_target("not-a-target")


def test_unknown_model_is_refused():
    with pytest.raises(ValueError, match="not in the control-board swap table"):
        advisor.advisor_families_for_model("S999")


def test_board_target_report_carries_swap_options():
    report = advisor.advisor_report_for_board_target("am3-s19k")
    book = report["families"][0]
    assert book["family"] == "aml"
    swaps = {o["board_target"]: o for o in book["swap_options"]}
    assert swaps["am3-s19k"]["install_authorization"] == "lab_only"
    assert swaps["am3-s19k"]["dcentos_installable"] is True
    assert "am3-s19k" in book["install_authorized_targets"]
    # CV classifier SKU: family-level denial, flagged as not matrix-backed.
    assert swaps["cv1835-s19kpro"]["install_authorization"] == "family_denied"
    assert swaps["cv1835-s19kpro"]["matrix_backed"] is False


def test_t21_exact_target_report_never_inherits_amlogic_writer_routes():
    report = advisor.advisor_report_for_board_target("am3-t21")
    book = report["families"][0]

    assert book["board_target"] == "am3-t21"
    assert book["install_authorized_targets"] == []
    assert [row["board_target"] for row in book["dcentos_package_targets"]] == [
        "am3-t21"
    ]
    assert all(row["planner_outcome"] == "evidence-gap" for row in book["install_paths"])
    assert all(not row["install_method"] for row in book["install_paths"])
    assert [row["board_target"] for row in book["flash_readiness"]] == ["amlogic-t21"]
    assert book["dcentos_side"]["build_targets"] == []
    rendered = json.dumps(book).lower()
    assert "fleet ota" not in rendered
    assert "rootfs_window_lab" not in rendered
    assert "use the host writer" not in rendered
    assert "rootfs-window writer" not in rendered
    assert "no supported producer, writer" in rendered


def test_t21_xilinx_exact_report_is_recovery_only_and_noninstallable():
    report = advisor.advisor_report_for_board_target("t21-xil")
    book = report["families"][0]

    assert book["family"] == "xil"
    assert book["board_target"] == "t21-xil"
    assert book["install_paths"] == []
    assert book["dcentos_package_targets"] == []
    assert book["install_authorized_targets"] == []
    assert book["dcentos_side"]["build_targets"] == []
    assert [row["board_target"] for row in book["flash_readiness"]] == [
        "t21-xil"
    ]
    swaps = {row["board_target"]: row for row in book["swap_options"]}
    assert swaps["t21-xil"]["install_authorization"] == "recovery_only"
    assert swaps["t21-xil"]["dcentos_installable"] is False


def test_swap_table_validator_catches_drift(tmp_path):
    matrix = list(advisor.load_enablement_matrix())
    broken = [
        row for row in matrix if row.board_target != "am2-s19j"
    ]
    problems = advisor.validate_swap_table(broken)
    assert any("am2-s19j" in problem for problem in problems)


# --- CLI surface ------------------------------------------------------------


def _cli_args(**kwargs):
    defaults = {
        "family": None,
        "board_target": None,
        "model": None,
        "list_families": False,
        "output_format": "json",
    }
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def test_cli_list_families_json(capsys):
    assert cli.run(_cli_args(list_families=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [row["family"] for row in payload] == ["xil", "bb", "aml", "cv"]


def test_cli_family_json_is_offline_envelope(capsys):
    assert cli.run(_cli_args(family="cv")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["device_contact"] == "none"
    assert payload["advisor_authorizes_execution"] is False
    book = payload["families"][0]
    assert book["family"] == "cv"
    assert book["install_paths"] == []


def test_cli_board_target_csv_has_rows(capsys):
    assert cli.run(_cli_args(board_target="am3-s19k", output_format="csv")) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert rows
    sections = {row["section"] for row in rows}
    assert "ssh_ladder" in sections
    assert "install_route" in sections
    for row in rows:
        assert "--yes" not in row["plan_command"]


def test_cli_unknown_target_exits_2(capsys):
    assert cli.run(_cli_args(board_target="bogus")) == 2
    assert "unknown board target" in capsys.readouterr().err


def test_cli_model_table_warns_on_ambiguity(capsys):
    assert cli.run(_cli_args(model="S19j Pro", output_format="table")) == 0
    captured = capsys.readouterr().out
    assert "never picks a board" in captured


def test_cli_table_renders_every_family(capsys):
    for family in advisor.ADVISOR_FAMILIES:
        capsys.readouterr()
        assert cli.run(_cli_args(family=family, output_format="table")) == 0
        assert "DCENT_OS" in capsys.readouterr().out


# --- stock → DCENT_OS OTA coverage (S9→S21 North Star) ---------------------

from dcent_toolbox.core.stock_ota_coverage import (  # noqa: E402
    build_stock_ota_coverage,
    validate_matrix_aliases,
)


@pytest.fixture(scope="module")
def ota_coverage():
    return build_stock_ota_coverage()


def test_ota_alias_table_is_consistent_with_enablement_matrix():
    assert validate_matrix_aliases() == []


def test_ota_coverage_envelope_is_offline_and_plan_only(ota_coverage):
    assert ota_coverage["device_contact"] == "none"
    assert ota_coverage["authorizes_execution"] is False
    assert ota_coverage["plan_only"] is True
    for row in ota_coverage["rows"]:
        assert row["device_contact"] == "none"
        assert row["authorizes_execution"] is False
        assert "--yes" not in row["plan_command"]


def test_ota_coverage_classifies_every_antminer_readiness_row(ota_coverage):
    # Every flash-readiness Antminer row appears exactly once.
    from dcent_toolbox.core.flash_readiness import build_flash_readiness

    expected = sorted(
        (row.model, row.board_target)
        for row in build_flash_readiness()
        if row.model.lower().startswith("antminer")
    )
    got = sorted((row["model"], row["board_target"]) for row in ota_coverage["rows"])
    assert got == expected


def test_ota_coverage_headline_classifications(ota_coverage):
    by_target = {row["board_target"]: row for row in ota_coverage["rows"]}
    assert by_target["am1-s9"]["ota_class"] == "ota_executable"
    assert by_target["am1-s9"]["stock_route_ids"] == [
        "stock-am1-s9-stock_phase1",
        "vnish-am1-s9-stock_phase1",
    ] or "stock-am1-s9-stock_phase1" in by_target["am1-s9"]["stock_route_ids"]
    assert by_target["am2-s19jpro-zynq"]["ota_class"] == "first_install_capsule_missing"
    assert by_target["am3-bb-s19jpro"]["ota_class"] == "sd_first_only"
    assert by_target["cv1835-s19jpro"]["ota_class"] == (
        "dcent_denied_cv1835_swap_or_sd_downgrade"
    )
    for target in (
        "amlogic-s21",
        "amlogic-s19j",
        "amlogic-s21pro",
        "amlogic-s19k",
    ):
        assert by_target[target]["ota_class"] == "ota_after_unlock_lab", target
        assert by_target[target]["authorizes_execution"] is False, target
    assert by_target["amlogic-s19k"]["install_authorization"] == "lab_only"
    assert by_target["amlogic-t21"]["ota_class"] == "not_supported_policy_denied"


def test_ota_executable_class_stays_singleton_s9(ota_coverage):
    executable = [
        row for row in ota_coverage["rows"] if row["ota_class"] == "ota_executable"
    ]
    # Only S9 may claim full OTA executability. If this pin trips because a
    # new lane genuinely earned the class, update the roadmap scoreboard in
    # the same change — never widen the class definition.
    assert [row["board_target"] for row in executable] == ["am1-s9"]


def test_amlogic_build_advice_excludes_noninstallable_t21_recipe(playbooks):
    amlogic = playbooks[advisor.FAMILY_AML]
    assert "am3-t21" not in amlogic["dcentos_side"]["build_targets"]
    assert "T21 is excluded" in amlogic["dcentos_side"]["artifact"]


def test_ota_coverage_summary_matches_rows(ota_coverage):
    total = sum(entry["rows"] for entry in ota_coverage["summary"].values())
    assert total == len(ota_coverage["rows"])
    for ota_class, entry in ota_coverage["summary"].items():
        actual = sum(
            1 for row in ota_coverage["rows"] if row["ota_class"] == ota_class
        )
        assert entry["rows"] == actual, ota_class


def test_ota_every_row_names_its_missing_piece(ota_coverage):
    for row in ota_coverage["rows"]:
        assert row["missing_for_ota"].strip()
        assert row["ota_class_label"].strip()
        assert row["plan_command"].startswith("dcent ")


def test_cli_ota_coverage_json_and_csv(capsys):
    assert cli.run(_cli_args(ota_coverage=True, output_format="json")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "stock_ota_coverage"
    assert payload["authorizes_execution"] is False
    assert any(
        row["board_target"] == "am1-s9"
        for row in payload["rows"]
    )
    assert cli.run(_cli_args(ota_coverage=True, output_format="csv")) == 0
    csv_out = capsys.readouterr().out
    assert "ota_class" in csv_out.splitlines()[0]
    assert "am1-s9" in csv_out


def test_cli_ota_coverage_table_renders(capsys):
    assert cli.run(_cli_args(ota_coverage=True, output_format="table")) == 0
    captured = capsys.readouterr().out
    assert "OTA executable today" in captured
    assert "plan-only" in captured


# --- installer parity map ---------------------------------------------------

from dcent_toolbox.core.installer_parity import build_installer_parity  # noqa: E402


@pytest.fixture(scope="module")
def parity():
    return build_installer_parity()


def test_parity_envelope_is_offline_and_evidence_tagged(parity):
    assert parity["device_contact"] == "none"
    assert parity["authorizes_execution"] is False
    assert parity["plan_only"] is True
    assert "held third-party installer RE corpus" in parity["evidence_corpus"]
    for ability in parity["abilities"]:
        assert ability["evidence"].strip(), ability["ability"]
        assert ability["reference_how"].strip(), ability["ability"]
        assert ability["dcent_status"] in {"have", "partial", "missing"}
        # Every non-have row must name its gap; have-rows must not.
        if ability["dcent_status"] != "have":
            assert ability["gap"].strip(), ability["ability"]
        else:
            assert ability["gap"] == ""


def test_parity_pins_the_decisive_missing_ability(parity):
    by_name = {a["ability"]: a for a in parity["abilities"]}
    dispatcher = by_name["Per-stock-firmware-label unlock dispatcher"]
    assert dispatcher["dcent_status"] == "missing"
    joined = dispatcher["reference_how"] + dispatcher["evidence"]
    for label in ("FR-1.12", "FR-1.76", "FR-1.104", "FR-1.28"):
        assert label in joined
    # The writers exist — parity must not overclaim the gap there.
    assert (
        by_name["Board-specific NAND/eMMC write kit"]["dcent_status"] == "have"
    )


def test_parity_summary_counts_match(parity):
    counts = parity["summary"]
    for status in ("have", "partial", "missing"):
        actual = sum(1 for a in parity["abilities"] if a["dcent_status"] == status)
        assert counts[status] == actual, status


def test_parity_foreign_payload_policy_present(parity):
    assert "own" in parity["foreign_payload_policy"]
    assert "own implementations" in parity["foreign_payload_policy"]


def test_cli_installer_parity_json_and_table(capsys):
    assert cli.run(_cli_args(installer_parity=True, output_format="json")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "installer_parity"
    assert payload["summary"]["missing"] >= 1
    assert cli.run(_cli_args(installer_parity=True, output_format="table")) == 0
    captured = capsys.readouterr().out
    assert "per-stock-label" in captured
    assert "plan-only" in captured


def test_cv_ota_coverage_missing_piece_decomposes_the_wall():
    """Challenge correction 2026-08-14: the CV row's missing-piece text must
    decompose the old blanket verdict — SD/boot rail structurally impossible,
    userspace OTA rail desk-proven present, three named DCENT gaps."""
    env = build_stock_ota_coverage()
    row = next(
        r for r in env["rows"] if r["board_target"] == "cv1835-s19jpro"
    )
    missing = row["missing_for_ota"]
    for needle in (
        "structurally impossible",
        "daemons",
        "daemonc",
        "bitmain.pub",
        "sd2nand",
        "swap",
        "re_pending",
    ):
        assert needle in missing, needle
    assert "no software path for anyone" not in missing
