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
from shlex import split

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
            assert "--accept-s19xp-stock-erase" not in command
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
    # Its exact registry row is denied; an AML sibling's writer cannot
    # authorize this board through the swap/advisor view.
    assert by_target["am3-s19jpro-aml"]["install_authorization"] == "denied"
    assert by_target["am3-s19jpro-aml"]["dcentos_installable"] is False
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
    assert "ttyS1 in the 2026-08-29 trial" in swaps["am3-s19k"]["notes"]
    assert "ttyS2 in the separate 2026-09-01 trial" in swaps["am3-s19k"]["notes"]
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
        "am2-s19",
        "am2-s19a",
        "am2-s19j",
        "am2-s19plus",
        "am2-s19pro",
        "am2-t17",
        "am2-t17e",
        "am2-t17plus",
        "am2-t19",
    ]
    packages = {row["board_target"]: row for row in xil["dcentos_package_targets"]}
    for target in ("am1-s9i", "am1-s9j"):
        assert packages[target]["install_authorization"] == "denied"
        assert packages[target]["persistent_update_allowed"] is False
        assert packages[target]["external_media_write_allowed"] is True
    for target in ("am2-s19", "am2-t19"):
        assert packages[target]["external_media_write_allowed"] is True
        assert packages[target]["install_authorization"] == "denied"
        assert packages[target]["persistent_update_allowed"] is False
        assert packages[target]["public_beta_install"] is False


def test_aml_playbook_includes_rootfs_window_routes(playbooks):
    aml = playbooks["aml"]
    route_ids = {route["route_id"] for route in aml["install_paths"]}
    assert "stock-amlogic-stock-rootfs_window_lab" not in route_ids
    assert "amlogic-s21-stock-rootfs_window_lab" in route_ids
    assert "amlogic-s19k-stock-rootfs_window_lab" in route_ids
    assert "amlogic-s21pro-stock-rootfs_window_lab" in route_ids
    # Both S19j Pro adapters bind exactly am3-s19jpro-aml in the install
    # policy table. Their declared facts are filtered while that row is denied.
    assert "amlogic-vnish-rootfs_window_lab" not in route_ids
    assert "amlogic-s19jpro-stock-rootfs_window_lab" not in route_ids
    package = next(
        row for row in aml["dcentos_package_targets"]
        if row["board_target"] == "am3-s19jpro-aml"
    )
    assert package["install_authorization"] == "denied"
    assert package["persistent_update_allowed"] is False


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
    assert targets == {"am2-s19j", "am2-xil-s19jpro-pic", "am3-bb-s19jpro", "am3-bb-s19jpro-pic",
                       "am3-s19jpro-aml", "am3-s19jpro-pic", "cv1835-s19jpro"}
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

    assert set(by_target) == {
        "am3-t21", "t21-xil", "cv1835-t21", "t21-xil-bhb68701-dash", "cv1835-t21-bhb68701-dash",
    }
    assert by_target["t21-xil"]["family"] == "xil"
    assert by_target["t21-xil"]["install_authorization"] == "recovery_only"
    assert by_target["t21-xil"]["dcentos_installable"] is False
    for target, controller_input, model_key in (
        ("t21-xil-bhb68701-dash", "t21-xil", "signed_zynq_model"),
        ("cv1835-t21-bhb68701-dash", "cv1835-t21", "signed_cvitek_model"),
    ):
        assert by_target[target]["dcentos_installable"] is False
        assert by_target[target]["stock_boot_inputs"]["controller_input_target"] == controller_input
        assert all(f"--board-target {target} " in command
                   for command in by_target[target][model_key]["commands"])
        playbook, = advisor.advisor_report_for_board_target(target)["families"]
        assert playbook["install_paths"] == []
        assert playbook[model_key]["commands"]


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
    assert swaps["cv1835-s19kpro"]["install_authorization"] == "denied"
    assert swaps["cv1835-s19kpro"]["matrix_backed"] is True


@pytest.mark.parametrize(
    ("target", "authorization", "matrix_backed"),
    [
        ("cv1835-s19kpro", "denied", True),
        ("cv1835-s19xp", "denied", True),
        ("cv1835-t21", "denied", True),
        ("cv1835-s21", "family_denied", False),
    ],
)
def test_cv1835_swap_options_follow_exact_matrix_coverage(target, authorization, matrix_backed):
    option = next(
        row for row in advisor.control_board_swap_options(target) if row["board_target"] == target
    )
    assert option["matrix_backed"] is matrix_backed
    assert option["install_authorization"] == authorization
    assert option["dcentos_installable"] is False
    assert option["installable_with_risk_ack"] is False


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
    assert book["stock_boot_inputs"]["board_target"] == "am3-t21"
    assert any(step.startswith("dcent sdcard boot-inputs verify --board-target am3-t21 ")
               for step in report["next_steps"])
    assert advisor.advisor_report_for_board_target("amlogic-t21") == report
    assert book["dcentos_side"]["build_targets"] == []
    preview, = book["ssh_access_ladder"]
    assert (preview["kind"], preview["state"]) == ("offline", "evidence-only")
    assert preview["plan_command"] == "dcent recovery t21-amlogic-inspect --source t21-flash-card-aml.zip"
    rendered = json.dumps(book).lower()
    assert "fleet ota" not in rendered
    assert "rootfs_window_lab" not in rendered
    assert "use the host writer" not in rendered
    assert "rootfs-window writer" not in rendered
    model = book["signed_t21_aml_model"]
    assert len(model["commands"]) == 2
    assert [command.split()[3] for command in model["boot_bundle_commands"]] == ["prepare", "verify", "copy", "resume"]
    assert all(step in report["next_steps"] for step in (*model["commands"], *model["boot_bundle_commands"]))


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
    model_commands = book["signed_zynq_model"]["commands"]
    assert [command.split()[3] for command in model_commands] == ["verify", "prepare", "recover"]
    assert all(command in report["next_steps"] for command in model_commands)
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


def test_cli_model_advice_prints_the_signed_beaglebone_workflow(capsys):
    args = _cli_args(model="S19j XP", output_format="table")
    assert cli.run(args) == 0
    output = capsys.readouterr().out
    assert "dcent sdcard bb-model prepare --board-target am3-bb-s19jxp" in output
    args.output_format = "csv"
    assert cli.run(args) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    matching = [row["board_target"] for row in rows if "BHB56804-PROFILE-EVIDENCE.json" in row["notes"]]
    assert matching == ["am3-bb-s19jxp"]


def test_cli_table_renders_every_family(capsys):
    for family in advisor.ADVISOR_FAMILIES:
        capsys.readouterr()
        assert cli.run(_cli_args(family=family, output_format="table")) == 0
        assert "DCENT_OS" in capsys.readouterr().out


def test_exact_s21_plus_cv_advice_exposes_local_stock_roles_and_signed_model(capsys):
    board = "cv1835-s21plus-hydro"
    source = "Antminer-S21+-Hyd.-merge-release-20250219073020.bmu"
    report = advisor.advisor_report_for_board_target(board)
    book, = report["families"]
    preview = book["stock_boot_inputs"]
    assert book["family"] == "cv"
    assert preview["source_artifacts"] == [source]
    assert preview["stock_subtype"] == "CVCtrl_H6HB70701"
    for action, key in (("inspect", "plan_command"), ("export", "export_command"),
                        ("verify", "verify_command"), ("resume", "resume_command")):
        expected = ["dcent", "sdcard", "boot-inputs", action, "--board-target", board, "--stock-bmu", source]
        if action != "inspect":
            expected.extend(("--directory", f"./{board}-stock-boot"))
        assert split(preview[key]) == expected
    model = book["signed_cvitek_model"]
    assert model["product_stock_lineage"]["product_hashboard_selectors"] == ["H6HB70701"]
    assert model["product_stock_lineage"]["address_interval"] == 1
    for action, command in zip(("verify", "prepare"), model["commands"], strict=True):
        assert command.startswith(f"dcent sdcard cvitek-model {action} --board-target {board} ")
    assert report["next_steps"] == [preview[key] for key in ("plan_command", "export_command", "verify_command",
                                                             "resume_command")] + model["commands"]
    assert report["device_contact"] == "none"
    assert not report["advisor_authorizes_execution"]
    assert not report["advisor_emits_execution_commands"]
    assert not book["install_authorized_targets"]
    assert not book["install_paths"]
    assert not book["ssh_access_ladder"]
    package, = book["dcentos_package_targets"]
    assert package["board_target"] == board
    assert package["install_authorization"] == "denied"
    assert "Offline Cvitek package author" in book["dcentos_side"]["artifact"]
    assert "physical SD boot remain unverified" in preview["proof_ceiling"]

    assert cli.run(_cli_args(board_target=board, output_format="table")) == 0
    shown = capsys.readouterr().out
    for action in ("inspect", "export", "verify", "resume"):
        assert f"boot-inputs {action}" in shown
    assert f"dcent sdcard cvitek-model prepare --board-target {board}" in shown
    assert "<ip>" not in shown

    xil = advisor.advisor_report_for_board_target("am2-s21plus-hydro")
    sibling, = xil["families"]
    assert sibling["family"] == "xil"
    xil_preview = sibling["stock_boot_inputs"]
    assert xil_preview["board_target"] == "am2-s21plus-hydro"
    assert "CVCtrl_H6HB70701" not in str(xil_preview)
    assert xil["next_steps"] == [xil_preview["plan_command"]]


@pytest.mark.parametrize("model", ("S21+ Hydro", "Antminer S21+ Hyd."))
def test_s21_plus_hydro_name_keeps_both_exact_controller_handoffs(model, capsys):
    advice = advisor.advisor_families_for_model(model)
    rows = {row["board_target"]: row for row in advice}
    expected = {
        "cv1835-s21plus-hydro": "cv",
        "am2-s21plus-hydro": "xil",
    }
    for target, family in expected.items():
        row = rows[target]
        assert row["family"] == family and row["ambiguous_model"]
        assert not row["dcentos_installable"]
        assert row["stock_boot_inputs"]["board_target"] == target
        assert f"--board-target {target}" in row["stock_boot_inputs"]["plan_command"]
    assert cli.run(_cli_args(model=model, output_format="table")) == 0
    output = capsys.readouterr().out
    assert "never picks a board" in output
    assert "dcent sdcard boot-inputs export --board-target cv1835-s21plus-hydro" in output
    assert "dcent sdcard cvitek-model prepare --board-target cv1835-s21plus-hydro" in output
    assert "dcent sdcard install --board-target am2-s21plus-hydro" in output


@pytest.mark.parametrize(("model", "target", "hashboard"), (
    ("Antminer S21+ Hyd. HV", "am2-s21plus-hydro-hv", "H6HB70704"),
    ("Antminer S21 XP Hyd. HV", "am2-s21xp-hydro-hv", "H6HB70502"),
))
def test_hydro_hv_advice_selects_only_exact_stock_handoff(model, target, hashboard):
    row, = advisor.advisor_families_for_model(model)
    assert row["board_target"] == target
    assert row["family"] == "xil" and not row["dcentos_installable"]
    assert f"--board-target {target} " in row["stock_boot_inputs"]["plan_command"]
    assert row["stock_boot_inputs"]["stock_hashboard_selector"] == hashboard
    assert row["stock_boot_inputs"]["original_psu_from_publisher"] == "APW11G0"
    report = advisor.advisor_report_for_board_target(target)
    assert report["families"][0]["stock_boot_inputs"] == row["stock_boot_inputs"]
    for action, command in zip(("verify", "prepare", "recover"), row["stock_boot_inputs"]["model_commands"], strict=True):
        assert command.startswith(f"dcent sdcard s21-hydro-hv-model {action} --board-target {target} ")
        assert command in report["next_steps"] and "--device" not in command


@pytest.mark.parametrize("model", ("Antminer S21e Hyd.", "S21e Hydro"))
def test_s21e_hydro_advice_distinguishes_controller_and_xp_stock_paths(model):
    xilinx = "am2-s21e-hydro"
    amlogic = "amlogic-s21ehydro"
    rows = {row["board_target"]: row for row in advisor.advisor_families_for_model(model)}
    assert set(rows) == {xilinx, amlogic}
    assert all(row["ambiguous_model"] and not row["dcentos_installable"] for row in rows.values())
    assert all(not row["installable_with_risk_ack"] for row in rows.values())
    assert "stock_boot_inputs" not in rows[amlogic]

    report = advisor.advisor_report_for_board_target(xilinx)
    book, = report["families"]
    preview = book["stock_boot_inputs"]
    assert rows[xilinx]["stock_boot_inputs"] == preview
    assert preview["source_artifacts"] == ["FR-1.42(251016-S21e Hyd.).bmu"]
    assert preview["proof_ceiling"] == "signed-idle-cpu-model"
    for action, command in zip(("verify", "prepare", "recover"), preview["model_commands"], strict=True):
        assert command.startswith(f"dcent sdcard s21e-hydro-model {action} --board-target {xilinx} ")
        assert "--device" not in command
    assert report["next_steps"] == [preview["plan_command"], *preview["model_commands"]]
    options = {row["board_target"]: row for row in book["swap_options"]}
    assert set(options) == {xilinx, amlogic}
    assert options[xilinx]["matrix_backed"]
    assert options[xilinx]["install_authorization"] == "denied"
    assert report["device_contact"] == "none" and not report["advisor_authorizes_execution"]
    assert not book["install_paths"] and not book["install_authorized_targets"]

    xp, = advisor.advisor_families_for_model("Antminer S21e XP Hyd.")
    assert xp["board_target"] == "am2-xil-s21e-xp-hydro"
    assert preview["source_artifacts"][0] not in xp["stock_boot_inputs"]["source_artifacts"]
    for action, command in zip(("verify", "prepare", "recover"), xp["stock_boot_inputs"]["model_commands"], strict=True):
        assert command.startswith(f"dcent sdcard s21e-xp-h6-model {action} --board-target {xp['board_target']} ")
        assert "--device" not in command


@pytest.mark.parametrize(("board", "model", "filename"), (
    ("amlogic-s23", "Antminer S23 Hyd.", "FR-1.29(260819-S23 Hyd.).bmu"),
    ("amlogic-u3s23h", "U3S23H", "FR-1.38(260817-U3S23H).bmu"),
))
def test_exact_s23_advisor_exposes_only_local_artifact_workflows(board, model, filename):
    report = advisor.advisor_report_for_board_target(board)
    book, = report["families"]
    preview = book["stock_recovery"]
    folder = f"./{board}-stock-recovery"
    prepare = [
        "dcent", "amlogic-route", "--prepare-stock-recovery", filename,
        "--expect-stock-board", board, "--output", folder,
    ]
    assert preview["source_artifacts"] == [filename]
    assert split(preview["plan_command"]) == prepare + ["--dry-run"]
    assert split(preview["resume_plan_command"]) == prepare + ["--resume-stock-recovery", "--dry-run"]
    assert split(preview["verify_command"]) == [
        "dcent", "amlogic-route", "--verify-stock-recovery", folder, "--expect-stock-board", board,
    ]
    assert report["next_steps"][:3] == [preview[key] for key in ("plan_command", "resume_plan_command", "verify_command")]
    assert report["device_contact"] == "none"
    assert report["plan_only"] is True
    assert not report["advisor_authorizes_execution"]
    assert not report["advisor_emits_execution_commands"]
    for section in ("ssh_access_ladder", "install_paths", "install_authorized_targets", "dcentos_package_targets"):
        assert book[section] == []
    assert book["dcentos_side"] == {}
    assert [row["board_target"] for row in book["flash_readiness"]] == [board]
    assert "stock_boot_inputs" not in book
    row, = advisor.advisor_families_for_model(model)
    assert row["stock_recovery"] == preview
    key, crossed = (("signed_s23_hydro_model", "signed_u3s23h_model") if board == "amlogic-s23"
                    else ("signed_u3s23h_model", "signed_s23_hydro_model"))
    model_media = book[key]
    assert model_media == row[key]
    assert crossed not in row and crossed not in book
    assert report["next_steps"][3:] == [*model_media["commands"], *model_media["boot_bundle_commands"]]
    assert [command.split()[3] for command in model_media["commands"]] == ["verify", "prepare"]
    assert [command.split()[3:6] for command in model_media["boot_bundle_commands"]] == [
        ["prepare", "--board-target", board], ["verify", "--board-target", board],
        ["copy", "--board-target", board], ["resume", "--board-target", board],
    ]
    assert row["family"] == "aml"
    assert not row["dcentos_installable"]


def test_s23e_u2h_advisor_exposes_signed_model_without_install_authority(capsys):
    target = "am2-s23e-u2h"
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    row, = advisor.advisor_families_for_model("Antminer S23e U2H")
    model = book["signed_s23e_model"]
    assert model == row["signed_s23e_model"]
    assert [command.split()[3] for command in model["commands"]] == ["verify", "prepare", "recover"]
    assert report["next_steps"][-3:] == model["commands"]
    assert report["plan_only"] and not report["advisor_authorizes_execution"]
    assert not row["dcentos_installable"] and not book["install_paths"]
    for output_format in ("table", "csv"):
        assert cli.run(_cli_args(board_target=target, output_format=output_format)) == 0
        assert "dcent sdcard s23e-model recover" in capsys.readouterr().out


@pytest.mark.parametrize("model", ("S23", "S23 XP Hydro", "S23 Immersion"))
def test_unbound_s23_model_does_not_select_stock_sibling(model):
    with pytest.raises(ValueError, match="not in the control-board swap table"):
        advisor.advisor_families_for_model(model)


def test_cli_s23_keeps_table_csv_and_xilinx_stock_paths_distinct(capsys):
    assert cli.run(_cli_args(board_target="amlogic-s23", output_format="table")) == 0
    shown = capsys.readouterr().out
    for required in ("FR-1.29", "--resume-stock-recovery", "--verify-stock-recovery", "issuer trust"):
        assert required in shown
    assert "<ip>" not in shown
    assert cli.run(_cli_args(board_target="amlogic-u3s23h", output_format="csv")) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert [row["section"] for row in rows] == [
        "stock_recovery_prepare_preview", "stock_recovery_resume_preview", "stock_recovery_verify",
    ]
    assert all(row["key"] == "amlogic-u3s23h" for row in rows)
    assert cli.run(_cli_args(model="S23 Hydro", output_format="csv")) == 0
    row, = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert row["board_target"] == "amlogic-s23"
    assert "--dry-run" in row["notes"]
    xil = advisor.advisor_report_for_board_target("am2-s23e-u2h")
    book, = xil["families"]
    assert "stock_recovery" not in book
    assert book["stock_boot_inputs"]["plan_command"] == (
        "dcent sdcard install --board-target am2-s23e-u2h --payload <stock.bmu> --dry-run"
    )


def test_s21_pro_plus_advisor_preserves_both_release_selectors(capsys):
    board = "amlogic-s21proplus"
    report = advisor.advisor_report_for_board_target(board)
    book, = report["families"]
    preview = book["stock_recovery"]
    releases = preview["releases"]
    assert [item["release"] for item in releases] == ["20261109", "20260814"]
    assert report["device_contact"] == "none"
    assert book["install_paths"] == book["install_authorized_targets"] == []
    for release in releases:
        date = release["release"]
        folder = f"./{board}-stock-recovery-{date}"
        selector = ["--expect-stock-board", board, "--expect-stock-release", date]
        prepare = ["dcent", "amlogic-route", "--prepare-stock-recovery", release["source_artifact"],
                   *selector, "--output", folder]
        assert split(release["plan_command"]) == prepare + ["--dry-run"]
        assert split(release["prepare_command"]) == prepare
        assert split(release["resume_plan_command"]) == prepare + ["--resume-stock-recovery", "--dry-run"]
        assert split(release["verify_command"]) == [
            "dcent", "amlogic-route", "--verify-stock-recovery", folder, *selector,
        ]
    candidate, = advisor.advisor_families_for_model("Antminer S21 Pro+")
    assert candidate["stock_recovery"] == preview
    assert not candidate["dcentos_installable"]
    assert cli.run(_cli_args(board_target=board, output_format="csv")) == 0
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert len(rows) == 8
    assert {row["detail"] for row in rows} == set(preview["source_artifacts"])
    assert all(row["state"] == "local_artifact_only" for row in rows)


def test_s19j_xp_cvitek_advice_keeps_install_evidence_board_specific():
    target = "cv1835-s19jxp"
    bb_target = "am3-bb-s19jxp"
    advice = {row["board_target"]: row for row in advisor.advisor_families_for_model("Antminer S19j XP")}
    assert set(advice) == {target, bb_target, "amlogic-s19jxp", "am3-s19jxp", "am2-xil-s19j-xp",
                           "cv1835-s19jxp-bhb56804-dash", "am2-xil-s19j-xp-bhb56804-dash"}
    assert all(row["ambiguous_model"] for row in advice.values())
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    assert book["family"] == "cv"
    preview = book["stock_boot_inputs"]
    assert advice[target]["stock_boot_inputs"] == preview
    assert all("stock_boot_inputs" not in advice[key] for key in (bb_target, "amlogic-s19jxp", "am3-s19jxp"))
    xilinx = advice["am2-xil-s19j-xp"]["stock_boot_inputs"]
    assert xilinx["board_target"] == "am2-xil-s19j-xp"
    assert len(xilinx["source_artifacts"]) == 2
    assert split(xilinx["plan_command"])[4] == "am2-xil-s19j-xp"
    assert not advice[target]["dcentos_installable"] and not book["install_paths"]
    assert split(preview["plan_command"]) == [
        "dcent", "sdcard", "boot-inputs", "inspect", "--board-target", target,
        "--stock-bmu", "Antminer-S19j-XP-merge-release-20250214022253.bmu",
    ]
    bb_report = advisor.advisor_report_for_board_target(bb_target)
    bb_book, = bb_report["families"]
    assert advice[bb_target]["family"] == "bb" and not advice[bb_target]["dcentos_installable"]
    assert not bb_book["install_paths"] and not bb_report["advisor_authorizes_execution"]
    signed_model = advice[bb_target]["signed_bbctrl_model"]
    assert signed_model["commands"] == bb_report["next_steps"]
    assert signed_model["hashboard_selectors"] == ["BHB56804", "BHB56804-"]
    assert all("--hashboard BHB56804 --profile-evidence <BHB56804-PROFILE-EVIDENCE.json>" in command
               for command in signed_model["commands"][:2])
    assert all("--hashboard BHB56804- --profile-evidence <BHB56804-DASH-PROFILE-EVIDENCE.json>" in command
               for command in signed_model["commands"][2:])
    assert all("signed_bbctrl_model" not in row for key, row in advice.items() if key != bb_target)


@pytest.mark.parametrize(("model", "target", "files"), (
    ("Antminer S19j Pro+", "cv1835-s19jproplus", ["Antminer-S19j-Pro+-merge-release-20230628120953.bmu"]),
    ("Antminer S19 XP Hydro", "cv1835-s19xp-hydro", [
        "Antminer-S19-XP-Hyd.-merge-release-20240924062054.bmu",
        "Antminer-S19-XP-Hyd.-merge-release-20230908041025.bmu",
    ]),
))
def test_cvitek_stock_advice_matches_the_model_and_exact_controller(model, target, files):
    by_target = {row["board_target"]: row for row in advisor.advisor_families_for_model(model)}
    card = by_target[target]
    assert card["family"] == "cv" and card["ambiguous_model"] and not card["dcentos_installable"]
    book, = advisor.advisor_report_for_board_target(target)["families"]
    preview = book["stock_boot_inputs"]
    assert preview == card["stock_boot_inputs"]
    assert preview["source_artifacts"] == files
    assert split(preview["plan_command"])[-3:] == [target, "--stock-bmu", files[0]]
    assert not book["install_paths"] and not book["install_authorized_targets"]


def test_s19j_xp_cvitek_dashed_model_uses_separate_plain_stock_inputs():
    target = "cv1835-s19jxp-bhb56804-dash"
    options = {row["board_target"]: row for row in advisor.advisor_families_for_model("Antminer S19j XP")}
    model = options[target]
    assert model["family"] == "cv" and not model["dcentos_installable"]
    stock = model["stock_boot_inputs"]
    assert stock["controller_input_target"] == "cv1835-s19jxp"
    assert "stock_hashboard_selectors" not in stock
    assert options["cv1835-s19jxp"]["stock_boot_inputs"]["stock_hashboard_selectors"] == ["BHB56804"]
    assert all(f"--board-target {target}" in command for command in stock["model_commands"])
    lineage = model["signed_cvitek_model"]["product_stock_lineage"]
    assert lineage["reference_hashboard_evidence"]["hashboard"] == "BHB56804-"
    assert not lineage["exact_cvitek_hashboard_binding_verified"]


def test_s19j_xp_zynq_dashed_model_uses_exact_february_stock_inputs():
    target = "am2-xil-s19j-xp-bhb56804-dash"
    stock_target = "am2-xil-s19j-xp"
    advice = {row["board_target"]: row for row in advisor.advisor_families_for_model("Antminer S19j XP")}
    model = advice[target]
    assert model["family"] == "xil" and not model["dcentos_installable"]
    stock = model["stock_boot_inputs"]
    assert stock["controller_input_target"] == stock_target
    assert stock["source_artifacts"] == ["Antminer-S19j-XP-merge-release-20250214022253.bmu"]
    assert "stock_hashboard_selectors" not in stock
    assert advice[stock_target]["stock_boot_inputs"]["stock_hashboard_selectors"] == ["BHB56804"]
    assert split(stock["export_command"])[4] == stock_target
    assert [split(command)[2:6] for command in model["signed_zynq_model"]["commands"]] == [
        ["s19j-xp-zynq-model", "verify", "--board-target", target],
        ["s19j-xp-zynq-model", "prepare", "--board-target", target],
    ]
    book, = advisor.advisor_report_for_board_target(target)["families"]
    assert book["signed_zynq_model"] == model["signed_zynq_model"]
    assert not book["install_paths"] and not book["install_authorized_targets"]


def test_stock_s19_xp_hydro_product_spelling_matches_only_that_model():
    canonical = advisor.advisor_families_for_model("Antminer S19 XP Hydro")
    assert advisor.advisor_families_for_model("Antminer S19 XP Hyd.") == canonical
    assert {row["board_target"] for row in canonical} >= {"cv1835-s19xp-hydro", "am2-s19xp-hydro"}
    plus = advisor.advisor_families_for_model("Antminer S19 XP+ Hydro")
    assert all(row["board_target"] != "cv1835-s19xp-hydro" for row in plus)


def test_s19j_pro_a_keeps_cvitek_and_amlogic_inputs_distinct_from_s19j_pro():
    target = "cv1835-s19jproa"
    amlogic_target = "am3-s19jproa"
    canonical = advisor.advisor_families_for_model("Antminer S19j Pro-A")
    assert advisor.advisor_families_for_model("Antminer S19j Pro A") == canonical
    variants = {row["board_target"]: row for row in canonical}
    assert set(variants) >= {target, amlogic_target, "am3-bb-s19jpro-a"}
    assert all(row["ambiguous_model"] for row in variants.values())
    assert "cv1835-s19jpro" not in variants and "am3-s19jpro-pic" not in variants
    cv, = advisor.advisor_report_for_board_target(target)["families"]
    assert not cv["install_paths"] and variants[target]["stock_boot_inputs"] == cv["stock_boot_inputs"]
    assert cv["stock_boot_inputs"]["source_artifacts"] == ["Antminer-S19j-Pro-A-merge-release-20221226011726.bmu"]
    amlogic, = advisor.advisor_report_for_board_target(amlogic_target)["families"]
    amlogic_stock = amlogic["stock_boot_inputs"]
    assert amlogic_stock == variants[amlogic_target]["stock_boot_inputs"]
    assert amlogic_stock["source_artifacts"] == cv["stock_boot_inputs"]["source_artifacts"]
    assert amlogic_stock["stock_hashboard_selectors"] == ["BHB42601_A"]
    assert "AMLCtrl_BHB42601_A" in amlogic_stock["proof_ceiling"]
    assert not amlogic["install_paths"] and not amlogic["install_authorized_targets"]
    pro, = advisor.advisor_report_for_board_target("cv1835-s19jpro")["families"]
    assert pro["stock_boot_inputs"]["source_artifacts"] == ["Antminer-S19j-Pro-merge-release-20221226125147.bmu"]
    assert pro["dcentos_side"]["gaps"]
    exact = next(row for row in pro["flash_readiness"] if row["board_target"] == "cv1835-s19jpro")
    assert "operator-built cv1835-s19jpro runtime candidate bundle" in exact["expected_artifacts"]


def test_s19j_plus_stock_recovery_stays_with_its_bbctrl_variant():
    target = "am3-bb-s19j-plus"
    model = advisor.advisor_families_for_model("Antminer S19j+")
    assert advisor.advisor_families_for_model("Antminer S19j Plus") == model
    assert {row["board_target"] for row in model} == {target, "am3-s19jplus", "am2-xil-s19j-plus", "cv1835-s19j-plus"}
    assert all(row["ambiguous_model"] for row in model)
    candidate = next(row for row in model if row["board_target"] == target)
    book, = advisor.advisor_report_for_board_target(target)["families"]
    preview = book["stock_boot_inputs"]
    assert candidate["stock_boot_inputs"] == preview
    assert preview["source_artifacts"] == ["Antminer-S19j+-Release-sd2nand-BBCtrl-2022-12262043.zip"]
    assert not candidate["dcentos_installable"] and not book["install_paths"]
    assert all(row["board_target"] != target for row in advisor.advisor_families_for_model("Antminer S19j Pro+"))


@pytest.mark.parametrize("variant", ("s19-88", "s19-126", "s19j", "s19j-plus"))
def test_cvitek_s19_series_model_uses_its_exact_archive_and_shared_donor(variant):
    target = f"cv1835-{variant}"
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    assert report["swap_table_consistent"] and report["plan_only"]
    assert not book["install_paths"] and not book["ssh_access_ladder"]
    assert "stock_boot_inputs" not in book
    inspect, export, build = report["next_steps"]
    assert "boot-inputs inspect --board-target cv1835-s19 " in inspect
    assert "boot-inputs export --board-target cv1835-s19 " in export
    assert f"--board-target {target} --variant-archive vnishfarm-{variant}-cv-nand" in build
    assert {row["board_target"] for row in book["flash_readiness"]} == {target}
    assert all("--device" not in command for command in report["next_steps"])


def test_pro_a_and_pro_plus_bbctrl_advice_keeps_stock_merge_separate():
    pro_a_target = "am3-bb-s19jpro-a"
    pro_plus_target = "am3-bb-s19jpro-plus"
    pro_a = advisor.advisor_report_for_board_target(pro_a_target)
    pro_a_book, = pro_a["families"]
    source, = pro_a_book["stock_boot_inputs"]["source_artifacts"]
    assert source == "Antminer-S19j-Pro-A-merge-release-20221226011726.bmu"
    assert pro_a["next_steps"][0].startswith(f"dcent sdcard boot-inputs inspect --board-target {pro_a_target} --stock-bmu ")
    assert not pro_a_book["install_paths"] and not pro_a_book["ssh_access_ladder"]

    pro_plus = advisor.advisor_report_for_board_target(pro_plus_target)
    pro_plus_book, = pro_plus["families"]
    assert "stock_boot_inputs" not in pro_plus_book
    assert pro_plus["next_steps"][0].startswith(f"dcent package am3-bb-evidence {pro_plus_target} ")
    assert not pro_plus_book["install_paths"] and not pro_plus_book["ssh_access_ladder"]
    assert {row["board_target"] for row in advisor.advisor_families_for_model("S19j Pro-A")} >= {pro_a_target}
    assert {row["board_target"] for row in advisor.advisor_families_for_model("S19j Pro+")} >= {pro_plus_target}


@pytest.mark.parametrize("target,stock_option", [
    ("am3-bb-s19j", "--stock-archive <exact-stock.zip>"),
    ("am3-bb-s19j-plus", "--stock-archive <exact-stock.zip>"),
    ("am3-bb-s19jpro-a", "--stock-bmu <exact-stock.bmu>"),
])
def test_signed_bbctrl_model_is_discoverable_under_its_exact_board(target, stock_option):
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    exact = next(row for row in advisor.build_flash_readiness() if row.board_target == target)
    commands = [step for step in report["next_steps"] if step.startswith("dcent sdcard bb-model ")]

    assert len(commands) == 2
    assert f"verify --board-target {target}" in commands[0]
    assert f"prepare --board-target {target}" in commands[1]
    assert all(stock_option in command for command in commands)
    assert "--output <new-model.img>" in commands[1]
    assert all(command in exact.next_steps for command in commands)
    assert not book["install_paths"] and not report["advisor_authorizes_execution"]
    assert not advisor.bb_model_commands("am3-bb-s19jpro")


def test_s19kpro_bbctrl_model_is_discoverable_without_a_physical_install_route():
    target = "am3-bb-s19kpro"
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    exact, = book["flash_readiness"]
    assert exact["board_target"] == target
    assert not book["install_paths"] and not book["install_authorized_targets"]
    assert not report["advisor_authorizes_execution"]
    selectors = ("BHB56902", "BHB56903", "BHB56907", "BHB56902-")
    assert len(report["next_steps"]) == 2 * len(selectors)
    for index, selector in enumerate(selectors):
        for action, command in zip(("verify", "prepare"), report["next_steps"][index * 2:index * 2 + 2]):
            assert command.startswith(f"dcent sdcard bb-model {action} --board-target {target} ")
            assert f"--hashboard {selector} --profile-evidence" in command
    assert all("--profile-evidence" in command and "--stock-archive" not in command
               for command in report["next_steps"])

    variants = {entry["board_target"]: entry for entry in advisor.advisor_families_for_model("Antminer S19k Pro")}
    assert all(entry["ambiguous_model"] for entry in variants.values())
    assert set(variants) >= {target, "am3-s19k", "cv1835-s19kpro"}
    assert variants[target]["signed_bbctrl_model"]["commands"] == report["next_steps"]
    assert variants[target]["signed_bbctrl_model"]["hashboard_selectors"] == list(selectors)
    assert not variants[target]["dcentos_installable"]


def test_s19jpro_nopic_bbctrl_advice_pairs_card_with_exact_stock_source():
    target = "am3-bb-s19jpro-nopic"
    report = advisor.advisor_report_for_board_target(target)
    commands = [step for step in report["next_steps"] if step.startswith("dcent sdcard bb-model ")]
    assert len(commands) == 6
    for pair in (commands[0:2], commands[2:4], commands[4:6]):
        assert all("--profile-evidence <BBB-S19J-NOPIC-PROFILE-EVIDENCE.json>" in command for command in pair)
        assert all("--stock-bmu <Antminer-S19j-Pro-merge-release-20221226125147.bmu>" in command for command in pair)
    assert [command.split("--hashboard ")[1].split()[0] for command in commands[::2]] == ["BHB42603", "BHB42631", "BHB42651"]
    assert not report["advisor_authorizes_execution"]


def test_s19jpro_nopic_amlogic_advice_carries_stock_observations_into_card_preparation():
    for board in ("42603", "42631", "42651"):
        report = advisor.advisor_report_for_board_target(f"am3-s19jpro-nopic-bhb{board}")
        commands = [step for step in report["next_steps"] if step.startswith(f"dcent sdcard s19jpro-bhb{board}-aml-model ")]
        assert len(commands) == 2
        for command in commands:
            assert "--stock-evidence <controller.json>" in command
            assert "--stock-bmu Antminer-S19j-Pro-merge-release-20221226125147.bmu" in command
        assert not report["advisor_authorizes_execution"]


def test_s19xp_bbctrl_advice_keeps_hashboard_specific_cards_separate():
    target = "am3-bb-s19xp"
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    exact, = book["flash_readiness"]
    assert exact["board_target"] == target
    assert not book["install_paths"] and not book["install_authorized_targets"]
    assert not report["advisor_authorizes_execution"]
    commands = report["next_steps"]
    assert len(commands) == 4
    for index, hashboard in enumerate(("BHB56801", "BHB56802")):
        for action, command in zip(("verify", "prepare"), commands[index * 2:index * 2 + 2]):
            assert command.startswith(f"dcent sdcard bb-model {action} --board-target {target} ")
            assert f"--hashboard {hashboard} --profile-evidence" in command
    variants = {entry["board_target"]: entry for entry in advisor.advisor_families_for_model("Antminer S19 XP")}
    assert set(variants) >= {target, "am3-s19xp", "cv1835-s19xp"}
    assert variants[target]["signed_bbctrl_model"]["commands"] == commands
    assert not variants[target]["dcentos_installable"]


def test_s19xpplus_air_bbctrl_advice_does_not_route_other_controller_or_hydro_media():
    target = "am3-bb-s19xpplus"
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    exact, = book["flash_readiness"]
    assert exact["board_target"] == target and "BHB68707" in exact["expected_artifacts"][0]
    assert not book["install_paths"] and not book["install_authorized_targets"]
    assert not report["advisor_authorizes_execution"]
    assert len(report["next_steps"]) == 2
    assert all(f"--board-target {target} " in command for command in report["next_steps"])
    air = {entry["board_target"]: entry for entry in advisor.advisor_families_for_model("S19 XP+ air")}
    hydro = {entry["board_target"] for entry in advisor.advisor_families_for_model("S19 XP+ Hydro")}
    assert {target, "am3-s19xp-plus"} <= set(air)
    assert air[target]["signed_bbctrl_model"]["commands"] == report["next_steps"]
    assert target not in hydro and "signed_bbctrl_model" not in air["am3-s19xp-plus"]


def test_s21_plus_plus_advice_prepares_only_the_dated_stock_recovery_kit():
    target = "amlogic-s21plusplus"
    model = "Antminer S21++"
    match = next(row for row in advisor.advisor_families_for_model(model) if row["board_target"] == target)
    book, = advisor.advisor_report_for_board_target(target)["families"]
    assert not match["dcentos_installable"] and not book["install_paths"]
    assert match["stock_recovery"] == book["stock_recovery"]
    release, = match["stock_recovery"]["releases"]
    assert release["release"] == "20260630"
    assert split(release["prepare_command"]) == [
        "dcent", "amlogic-route", "--prepare-stock-recovery", "FR-1.6(260630-S21++).bmu",
        "--expect-stock-board", target, "--expect-stock-release", "20260630", "--output",
        f"./{target}-stock-recovery-20260630",
    ]


def test_s21_immersion_advice_keeps_the_exact_stock_kit_and_signed_model():
    target = "amlogic-s21imm"
    variant, = advisor.advisor_families_for_model("Antminer S21 Immersion")
    assert variant["board_target"] == target and not variant["dcentos_installable"]
    for alias in ("Antminer S21Imm", "S21 Imm.", "S21 (immersion)"):
        assert advisor.advisor_families_for_model(alias) == [variant]
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    assert not book["install_paths"] and not book["install_authorized_targets"]
    assert variant["stock_recovery"] == book["stock_recovery"]
    release, = book["stock_recovery"]["releases"]
    assert release["source_artifact"] == "Antminer-S21Imm-AML-release-202408061155.bmu"
    assert variant["stock_boot_inputs"] == book["stock_boot_inputs"]
    assert book["stock_boot_inputs"]["stock_hashboard_selectors"] == ["IHB68601"]
    assert "AMLCtrl_IHB68601" in book["stock_boot_inputs"]["proof_ceiling"]
    assert release["release"] == "20240806"
    assert "--expect-stock-board amlogic-s21imm --expect-stock-release 20240806" in release["prepare_command"]
    assert any("build_s21_immersion_management_model.py verify" in step for step in report["next_steps"])


@pytest.mark.parametrize(("model", "alias", "target", "archive", "date"), (
    ("Antminer S21+", "S21 Plus", "amlogic-s21plus", "FR-1.15(250422-S21+).bmu", "20250422"),
    ("Antminer S21 XP Immersion", "S21 XP Imm.", "amlogic-s21xpimm", "FR-1.38(251031-S21XP-Imm).bmu", "20251031"),
))
def test_recovery_advice_separates_s21_plus_and_xp_immersion(model, alias, target, archive, date):
    variant, = advisor.advisor_families_for_model(model)
    assert advisor.advisor_families_for_model(alias) == [variant]
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    assert variant["board_target"] == target and not variant["dcentos_installable"] and not book["install_paths"]
    assert variant["stock_recovery"] == book["stock_recovery"]
    release, = book["stock_recovery"]["releases"]
    assert (release["source_artifact"], release["release"]) == (archive, date)
    verifier, = [step for step in report["next_steps"] if "build_s21_immersion_management_model.py verify" in step]
    assert f"--board {target} " in verifier


@pytest.mark.parametrize(("target", "board_option"), (
    ("amlogic-s21plus", "--board amlogic-s21plus "),
    ("amlogic-s21imm", ""),
    ("amlogic-s21xpimm", "--board amlogic-s21xpimm "),
    ("amlogic-s21plusplus", None),
))
def test_stock_recovery_table_preserves_exact_management_hint(target, board_option, capsys):
    assert cli.run(_cli_args(board_target=target, output_format="table")) == 0
    output = " ".join(capsys.readouterr().out.split())
    assert output.count("dcent amlogic-route ") == 4
    verifier = "python3 projects/dcentos/scripts/build_s21_immersion_management_model.py verify "
    if board_option is None:
        assert verifier not in output
        return
    assert output.count(verifier) == 1
    assert f"{verifier}{board_option}--output <owned-model-directory>" in output
    assert "authorizes execution: false" in output


def test_u3_hydro_product_alias_does_not_borrow_the_h6_variant():
    u3 = advisor.advisor_families_for_model("Antminer U3 S21e XP Hydro")
    canonical = advisor.advisor_families_for_model("U3S21EXPH")
    assert u3 == canonical
    rows = {row["board_target"]: row for row in canonical}
    assert set(rows) == {"am2-u3s21exph", "cv1835-u3s21exph"}
    assert all(not row["dcentos_installable"] for row in rows.values())
    cv = rows["cv1835-u3s21exph"]
    assert "stock_boot_inputs" not in cv
    assert cv["signed_cvitek_model"]["product_stock_lineage"]["product_hashboard_selectors"] == ["H1HB70601", "H1HB70602", "H1HB70603"]
    assert all("dcent sdcard cvitek-model " in command for command in cv["signed_cvitek_model"]["commands"])
    h6 = advisor.advisor_families_for_model("Antminer S21e XP Hydro")
    assert all(item["board_target"] not in rows for item in h6)


def test_s19_pro_plus_hydro_published_spelling_preserves_model_and_stock_boundaries():
    target = "am2-s19pro-plus-hydro"
    plus = advisor.advisor_families_for_model("Antminer S19 Pro Plus Hydro")
    assert plus == advisor.advisor_families_for_model("Antminer S19 Pro+ Hydro")
    exact = next(row for row in plus if row["board_target"] == target)
    assert not exact["dcentos_installable"]
    preview = exact["stock_boot_inputs"]
    assert preview["publisher_hashboard_ids"] == ["HHB42601", "HHB42602", "HHB42631"]
    assert preview["original_psu_from_publisher"] == "APW111721a"
    assert preview["source_artifacts"] == ["Antminer-S19Pro+-Hydro-release-202303081530.bmu"]
    verify, prepare, restore = preview["model_commands"]
    assert verify.startswith("dcent sdcard s19-pro-plus-hydro-model verify ")
    assert prepare.startswith("dcent sdcard s19-pro-plus-hydro-model prepare ")
    assert "--used-card" in restore
    report = advisor.advisor_report_for_board_target(target)
    assert report["next_steps"][-3:] == [verify, prepare, restore]
    assert not report["advisor_authorizes_execution"]
    for sibling in ("Antminer S19 Pro Hydro", "Antminer S19j Pro+"):
        distinct = advisor.advisor_families_for_model(sibling)
        assert target not in {row["board_target"] for row in distinct}


def test_s19_pro_hydro_120_advice_keeps_held_sd_separate_from_pro_plus_stock(capsys):
    target = "am2-s19pro-hydro-120"
    held_target = "am2-xil-s19pro-hydro-120"
    command = f"dcent recovery xilinx-held {held_target} --json"
    variant, = advisor.advisor_families_for_model("Antminer S19 Pro Hydro (120)")
    assert advisor.advisor_families_for_model("S19 Pro Hydro 120") == [variant]
    assert variant["board_target"] == target and variant["install_authorization"] == "denied"
    assert not variant["dcentos_installable"] and not variant["installable_with_risk_ack"]
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    assert report["device_contact"] == "none" and report["next_steps"] == [command]
    assert book["held_vendor_sd"] == variant["held_vendor_sd"]
    assert book["held_vendor_sd"]["archive_sha256"] == (
        "8a961eafcba2c52a52f0dc5b8051a0871fc613cde871e463d924665d3dc9c8cb"
    )
    assert all(not book[key] for key in ("install_paths", "ssh_access_ladder", "install_authorized_targets"))
    assert "stock_boot_inputs" not in book and "signed_native_sd" not in book
    plus, = advisor.advisor_report_for_board_target("am2-s19pro-plus-hydro")["families"]
    assert "held_vendor_sd" not in plus
    assert plus["stock_boot_inputs"]["source_artifacts"] == ["Antminer-S19Pro+-Hydro-release-202303081530.bmu"]
    assert cli.run(_cli_args(board_target=target, output_format="table")) == 0
    assert " ".join(capsys.readouterr().out.split()).count(command) == 1


def test_s19_xp_plus_advisor_keeps_model_commands_local(ota_coverage):
    target = "am3-s19xp-plus"
    variants = advisor.advisor_families_for_model("Antminer S19 XP+ air")
    assert advisor.advisor_families_for_model("S19 XP+") == variants
    air, = (entry for entry in variants if entry["board_target"] == target)
    assert air["board_target"] == target and air["install_authorization"] == "denied"
    assert not air["dcentos_installable"] and not air["installable_with_risk_ack"]
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    assert report["device_contact"] == "none" and not report["advisor_authorizes_execution"]
    assert report["next_steps"] == [air["signed_management_model"]["verify_command"]]
    assert book["signed_management_model"] == air["signed_management_model"]
    assert all(not book[key] for key in ("install_paths", "ssh_access_ladder", "install_authorized_targets",
                                         "dcentos_package_targets", "swap_options"))
    assert {row["board_target"] for row in book["flash_readiness"]} == {target}
    assert all(key not in book for key in ("stock_boot_inputs", "stock_recovery", "signed_native_sd"))
    for sibling in ("am3-s19xp", "am2-s19xp-plus-hydro", "amlogic-s21plus"):
        assert "signed_management_model" not in advisor.advisor_report_for_board_target(sibling)["families"][0]
    ota = next(row for row in ota_coverage["rows"] if row["board_target"] == target)
    assert ota["matrix_target"] == target and ota["install_authorization"] == "denied"
    assert ota["ota_class"] == "not_supported_policy_denied"
    assert not ota["stock_route_ids"] and not ota["authorizes_execution"]


def test_s19_88_advisor_keeps_exact_amlogic_and_zynq_guidance_separate(ota_coverage):
    target = "am3-s19-88"
    variants = advisor.advisor_families_for_model("Antminer S19 (88)")
    assert advisor.advisor_families_for_model("S19 (88)") == variants
    assert advisor.advisor_families_for_model("Antminer S19J88") == variants
    nopic = {item["board_target"]: item for item in advisor.advisor_families_for_model("Antminer S19J88NoPic")}
    assert set(nopic) == {"am2-s19j-88-nopic", "am3-bb-s19j-88-nopic", "am3-s19j-88-nopic"}
    for controller in ("am2", "am3-bb"):
        assert nopic[f"{controller}-s19j-88-nopic"]["stock_boot_inputs"]["stock_hashboard_selectors"] == [
            "BHB42811", "BHB42821", "BHB42831",
        ]
    assert "stock_hashboard_selectors" not in nopic["am3-s19j-88-nopic"]["stock_boot_inputs"]
    by_target = {row["board_target"]: row for row in variants}
    assert {target, "am2-s19-88", "am3-bb-s19-88", "am2-xil-s19-88"} <= by_target.keys()
    assert all(row["ambiguous_model"] for row in variants)
    aml, zynq = by_target[target], by_target["am2-s19-88"]
    assert aml["install_authorization"] == "denied"
    assert not aml["dcentos_installable"] and not aml["installable_with_risk_ack"]
    assert "AMLCtrl_BHB42801" in aml["stock_boot_inputs"]["proof_ceiling"]
    assert {row["board_target"] for row in variants if "signed_management_model" in row} == {target}
    assert zynq["stock_boot_inputs"]["source_artifacts"] == ["Antminer-S19-merge-release-20221227070716.bmu"]
    bb = by_target["am3-bb-s19-88"]
    assert bb["stock_boot_inputs"]["source_artifacts"] == zynq["stock_boot_inputs"]["source_artifacts"]
    assert bb["stock_boot_inputs"]["stock_hashboard_selectors"] == ["BHB42801"]
    assert "BBCtrl_BHB42801" in bb["stock_boot_inputs"]["proof_ceiling"]
    assert not bb["dcentos_installable"]

    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    assert report["device_contact"] == "none" and not report["advisor_authorizes_execution"]
    assert report["next_steps"] == [aml["signed_management_model"]["verify_command"]]
    assert book["signed_management_model"] == aml["signed_management_model"]
    assert all(not book[key] for key in ("install_paths", "ssh_access_ladder", "install_authorized_targets",
                                         "dcentos_package_targets", "swap_options"))
    assert {row["board_target"] for row in book["flash_readiness"]} == {target}
    assert book["stock_boot_inputs"] == aml["stock_boot_inputs"]
    assert all(key not in book for key in ("stock_recovery", "signed_native_sd"))
    zynq_book, = advisor.advisor_report_for_board_target("am2-s19-88")["families"]
    assert zynq_book["stock_boot_inputs"] == zynq["stock_boot_inputs"]
    assert "signed_management_model" not in zynq_book

    ota = next(row for row in ota_coverage["rows"] if row["board_target"] == target)
    assert ota["matrix_target"] == target and ota["install_authorization"] == "denied"
    assert ota["ota_class"] == "not_supported_policy_denied"
    assert not ota["stock_route_ids"] and not ota["authorizes_execution"]


def test_s19_126_published_alias_keeps_controller_handoffs_separate():
    retail = advisor.advisor_families_for_model("S19 (126)")
    assert advisor.advisor_families_for_model("Antminer S19J126NoPic") == retail
    zynq, = [item for item in retail if item["board_target"] == "am2-s19j-126-nopic"]
    assert zynq["stock_boot_inputs"]["stock_hashboard_selectors"] == ["BHB42841"]
    bbctrl, = [item for item in retail if item["board_target"] == "am3-bb-s19j-126-nopic"]
    assert bbctrl["stock_boot_inputs"]["stock_hashboard_selectors"] == ["BHB42841"]
    assert "--board-target am3-bb-s19j-126-nopic " in bbctrl["stock_boot_inputs"]["export_command"]
    aml, = [item for item in retail if item["family"] == "aml"]
    assert "opaque datafile" in aml["stock_boot_inputs"]["proof_ceiling"]
    assert "stock_hashboard_selectors" not in aml["stock_boot_inputs"]


def test_s19k_pro_nopic_advisor_keeps_exact_controller_hashboards_distinct():
    families = advisor.advisor_families_for_model("Antminer S19k Pro NoPIC")
    targets = {item["board_target"]: item for item in families}
    assert set(targets) == {
        "am2-s19kpro-bhb56902", "am2-s19kpro-bhb56903", "am2-s19kpro-bhb56907",
        "am2-s19kpro-bhb56902-dash", "cv1835-s19kpro-nopic-bhb56902-dash",
        "cv1835-s19kpro-nopic", "am3-bb-s19kpro", "am3-s19kpro-nopic",
    }
    for reference in ("am2-s19kpro-bhb56903", "am2-s19kpro-bhb56907"):
        assert "stock_boot_inputs" not in targets[reference]
    assert "opaque datafile" in targets["am3-s19kpro-nopic"]["stock_boot_inputs"]["proof_ceiling"]
    assert targets["am2-s19kpro-bhb56902"]["stock_boot_inputs"]["stock_hashboard_selectors"] == ["BHB56902"]
    cvitek = targets["cv1835-s19kpro-nopic"]["stock_boot_inputs"]
    assert cvitek["stock_hashboard_selectors"] == ["BHB56902", "BHB56903", "BHB56907"]
    assert all("cvitek-nopic-model" in command for command in cvitek["model_commands"])
    bbctrl = targets["am3-bb-s19kpro"]
    assert "stock_boot_inputs" not in bbctrl
    assert bbctrl["signed_bbctrl_model"]["hashboard_selectors"] == ["BHB56902", "BHB56903", "BHB56907", "BHB56902-"]
    for target, source, key in (
        ("am2-s19kpro-bhb56902-dash", "am2-s19kpro-bhb56902", "signed_zynq_model"),
        ("cv1835-s19kpro-nopic-bhb56902-dash", "cv1835-s19kpro-nopic", "signed_cvitek_model"),
    ):
        preview = targets[target]["stock_boot_inputs"]
        assert preview["controller_input_target"] == source
        assert "stock_hashboard_selectors" not in preview
        exact = advisor.advisor_report_for_board_target(target)
        playbook, = exact["families"]
        assert not playbook["install_paths"] and not exact["advisor_authorizes_execution"]
        assert playbook[key]["commands"] == targets[target][key]["commands"]
        assert all(f"--board-target {target} " in command for command in playbook[key]["commands"])
    assert all(not item["dcentos_installable"] for item in targets.values())


def test_s19_126_advisor_keeps_signed_model_separate_from_bhb42801_stock_inputs(ota_coverage):
    target = "am3-s19-126"
    families = advisor.advisor_families_for_model("Antminer S19 (126)")
    assert advisor.advisor_families_for_model("S19 (126)") == families
    by_target = {family["board_target"]: family for family in families}
    assert by_target.keys() == {target, "cv1835-s19-126", "am2-s19j-126-nopic", "am3-bb-s19j-126-nopic"}
    aml = by_target[target]
    assert aml["board_target"] == target and aml["install_authorization"] == "denied"
    assert not aml["dcentos_installable"] and not aml["installable_with_risk_ack"]
    assert "AMLCtrl_BHB42XXX" in aml["stock_boot_inputs"]["proof_ceiling"]

    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    assert report["device_contact"] == "none" and not report["advisor_authorizes_execution"]
    assert report["next_steps"] == [aml["signed_management_model"]["verify_command"]]
    assert book["signed_management_model"] == aml["signed_management_model"]
    assert all(not book[key] for key in ("install_paths", "ssh_access_ladder", "install_authorized_targets",
                                         "dcentos_package_targets", "swap_options"))
    assert book["stock_boot_inputs"] == aml["stock_boot_inputs"]
    assert all(key not in book for key in ("stock_recovery", "signed_native_sd"))
    zynq_book, = advisor.advisor_report_for_board_target("am2-s19-88")["families"]
    assert zynq_book["stock_boot_inputs"]["board_target"] == "am2-s19-88"
    assert "signed_management_model" not in zynq_book

    ota = next(row for row in ota_coverage["rows"] if row["board_target"] == target)
    assert ota["matrix_target"] == target and ota["install_authorization"] == "denied"
    assert ota["ota_class"] == "not_supported_policy_denied"
    assert not ota["stock_route_ids"] and not ota["authorizes_execution"]


def test_s19j_plus_advisor_keeps_amlogic_and_bbctrl_guards_separate(ota_coverage):
    target, bb_target = "am3-s19jplus", "am3-bb-s19j-plus"
    models = advisor.advisor_families_for_model("Antminer S19j+")
    assert advisor.advisor_families_for_model("S19j+") == models
    by_target = {row["board_target"]: row for row in models}
    assert {target, bb_target} <= by_target.keys()
    assert all(row["ambiguous_model"] for row in models)
    assert {row["board_target"] for row in models if "signed_management_model" in row} == {target}
    aml, bb = by_target[target], by_target[bb_target]
    assert aml["install_authorization"] == "denied" and not aml["dcentos_installable"]
    assert "stock_boot_inputs" not in aml and bb["stock_boot_inputs"]["board_target"] == bb_target

    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    assert report["device_contact"] == "none" and not report["advisor_authorizes_execution"]
    assert report["next_steps"] == [aml["signed_management_model"]["verify_command"]]
    assert book["signed_management_model"] == aml["signed_management_model"]
    assert all(not book[key] for key in ("install_paths", "ssh_access_ladder", "install_authorized_targets",
                                         "dcentos_package_targets", "swap_options"))
    assert all(key not in book for key in ("stock_boot_inputs", "stock_recovery", "signed_native_sd"))
    assert all(row["board_target"] != target for row in advisor.advisor_families_for_model("Antminer S19j Pro+"))

    ota = next(row for row in ota_coverage["rows"] if row["board_target"] == target)
    assert ota["matrix_target"] == target and ota["install_authorization"] == "denied"
    assert ota["ota_class"] == "not_supported_policy_denied"
    assert not ota["stock_route_ids"] and not ota["authorizes_execution"]


def test_exact_s19_classic_fit_model_advice_is_separate_from_stock_and_other_controllers(ota_coverage):
    target = "am3-s19-classic"
    model = {row["board_target"]: row for row in advisor.advisor_families_for_model("Antminer S19")}
    assert target in model and "am2-s19" in model
    bbctrl = model["am3-bb-s19-classic"]
    assert bbctrl["signed_bbctrl_model"]["hashboard_selectors"] == ["NBS1902"]
    assert "stock_boot_inputs" in bbctrl
    assert not bbctrl["dcentos_installable"]
    assert not model[target]["dcentos_installable"]
    assert "signed_management_model" not in model["am2-s19"]
    assert "AMLCtrl_BHB42XXX" in model[target]["stock_boot_inputs"]["proof_ceiling"]
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    verify, prepare = report["next_steps"]
    assert verify.startswith("dcent sdcard s19-nbs1902-model verify --board-target am3-s19-classic ")
    assert prepare.startswith("dcent sdcard s19-nbs1902-model prepare --board-target am3-s19-classic ")
    assert model[target]["signed_management_model"] == book["signed_management_model"]
    assert not book["install_paths"] and not report["advisor_authorizes_execution"]
    ota = next(row for row in ota_coverage["rows"] if row["board_target"] == target)
    assert ota["ota_class"] == "not_supported_policy_denied" and ota["matrix_target"] == ""
    assert not ota["stock_route_ids"] and not ota["authorizes_execution"]


def test_s19_pro_amlogic_model_advice_keeps_preparation_separate_from_installation(ota_coverage):
    target = "am3-s19pro-aml"
    variants = advisor.advisor_families_for_model("Antminer S19 Pro")
    assert advisor.advisor_families_for_model("S19 Pro") == variants
    rows = {row["board_target"]: row for row in variants}
    assert set(rows) == {"am2-s19pro", "am3-bb-s19pro", "cv1835-s19pro", target}
    assert all(row["ambiguous_model"] for row in variants)
    assert [row["board_target"] for row in variants if "signed_management_model" in row] == [target]
    assert rows["am3-bb-s19pro"]["stock_boot_inputs"]["board_target"] == "am3-bb-s19pro"
    cv = rows["cv1835-s19pro"]
    assert cv["stock_boot_inputs"]["source_artifacts"] == ["Antminer-S19-Pro-merge-release-20221226124238.bmu"]
    assert not cv["dcentos_installable"]
    assert cv["signed_cvitek_model"]["product_stock_lineage"]["product_topology_controller"] == "zynq"
    assert rows[target]["install_authorization"] == "denied" and not rows[target]["dcentos_installable"]
    assert not rows[target]["installable_with_risk_ack"]
    assert "AMLCtrl_BHB42XXX" in rows[target]["stock_boot_inputs"]["proof_ceiling"]
    for model in ("Antminer S19", "Antminer S19j Pro", "Antminer S19j Pro+"):
        assert all(row["board_target"] != target for row in advisor.advisor_families_for_model(model))

    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    assert report["device_contact"] == "none" and not report["advisor_authorizes_execution"]
    assert report["next_steps"] == [rows[target]["signed_management_model"]["verify_command"]]
    assert all(not book[key] for key in ("install_paths", "ssh_access_ladder", "install_authorized_targets",
                                         "dcentos_package_targets", "swap_options"))
    assert book["stock_boot_inputs"] == rows[target]["stock_boot_inputs"]
    assert all(key not in book for key in ("stock_recovery", "signed_native_sd"))

    ota = next(row for row in ota_coverage["rows"] if row["board_target"] == target)
    assert ota["matrix_target"] == "" and ota["install_authorization"] == "no_matrix_row"
    assert ota["ota_class"] == "not_supported_policy_denied"
    assert not ota["stock_route_ids"] and not ota["authorizes_execution"]


@pytest.mark.parametrize("target", ["am3-s19xp-plus", "am3-s19-88", "am3-s19-126", "am3-s19jplus", "am3-s19pro-aml"])
@pytest.mark.parametrize("output_format", ["table", "json", "csv"])
def test_s19_management_model_advisor_cli_exposes_exact_board_selector(target, output_format, capsys):
    assert cli.run(_cli_args(board_target=target, output_format=output_format)) == 0
    output = capsys.readouterr().out
    if output_format == "json":
        command, = json.loads(output)["next_steps"]
    elif output_format == "csv":
        row, = (row for row in csv.DictReader(io.StringIO(output)) if row["section"] == "signed_management_model")
        assert row["key"] == target
        command = row["plan_command"]
    else:
        command = " ".join(output.split())
        assert "device contact: none" in command
    assert command.count(f"verify --board {target} --output <owned-model-directory>") == 1


def test_hydro_stock_advisor_table_lists_the_exact_target_roster(capsys):
    assert cli.run(_cli_args(board_target="am2-s21e-hydro", output_format="table")) == 0
    output = " ".join(capsys.readouterr().out.split())
    assert "Stock hashboard selectors H6HB70801, H6HB70802" in output


@pytest.mark.parametrize(("suffix", "model", "archive"), (
    ("s19j", "S19j", "Antminer-S19j-Release-sd2nand-BBCtrl-20210622.zip"),
    ("s19jpro", "S19j Pro", "Antminer-S19j-Pro-Release-sd2nand-BBCtrl-20210622.zip"),
))
def test_bbctrl_stock_inputs_stay_with_the_exact_board(suffix, model, archive):
    board = f"am3-bb-{suffix}"
    report = advisor.advisor_report_for_board_target(board)
    book, = report["families"]
    preview = book["stock_boot_inputs"]
    assert book["family"] == "bb"
    assert preview["source_artifacts"] == [archive]
    for action, key in (("inspect", "plan_command"), ("export", "export_command"),
                        ("resume", "resume_command"), ("verify", "verify_command")):
        command = ["dcent", "sdcard", "boot-inputs", action, "--board-target", board, "--stock-archive", archive]
        if action != "inspect":
            command += ["--directory", f"./{board}-stock-boot"]
        assert split(preview[key]) == command
    candidate = next(row for row in advisor.advisor_families_for_model(model) if row["board_target"] == board)
    assert candidate["stock_boot_inputs"] == preview
    assert candidate["dcentos_installable"] is (suffix == "s19jpro")


def test_s19j_pro_pic_advisor_keeps_exact_bmu_separate_from_june_recovery():
    target = "am3-bb-s19jpro-pic"
    original = "am3-bb-s19jpro"
    rows = {row["board_target"]: row for row in advisor.advisor_families_for_model("S19j Pro")}
    stock = rows[target]["stock_boot_inputs"]
    assert stock["source_artifacts"] == ["Antminer-S19j-Pro-merge-release-20221226125147.bmu"]
    assert stock["stock_hashboard_selectors"] == ["BHB42601", "BHB42621", "BHB42641"]
    assert "BBCtrl_BHB42601" in stock["proof_ceiling"]
    assert not rows[target]["dcentos_installable"]
    assert rows[original]["stock_boot_inputs"]["source_artifacts"] == [
        "Antminer-S19j-Pro-Release-sd2nand-BBCtrl-20210622.zip"
    ]
    book, = advisor.advisor_report_for_board_target(target)["families"]
    assert book["stock_boot_inputs"] == stock
    assert not book["install_paths"] and not book["install_authorized_targets"]

    zynq_target = "am2-xil-s19jpro-pic"
    zynq = rows[zynq_target]["stock_boot_inputs"]
    assert zynq["stock_hashboard_selectors"] == stock["stock_hashboard_selectors"]
    assert split(zynq["plan_command"])[4] == zynq_target
    assert not rows[zynq_target]["dcentos_installable"]
    zynq_book, = advisor.advisor_report_for_board_target(zynq_target)["families"]
    assert zynq_book["stock_boot_inputs"] == zynq
    assert not zynq_book["install_paths"] and not zynq_book["install_authorized_targets"]

    cvitek_target = "cv1835-s19jpro"
    cvitek = rows[cvitek_target]["stock_boot_inputs"]
    assert cvitek["stock_hashboard_selectors"] == stock["stock_hashboard_selectors"]
    assert cvitek["source_artifacts"] == stock["source_artifacts"]
    cvitek_book, = advisor.advisor_report_for_board_target(cvitek_target)["families"]
    assert cvitek_book["stock_boot_inputs"] == cvitek

    amlogic_target = "am3-s19jpro-pic"
    amlogic = rows[amlogic_target]["stock_boot_inputs"]
    assert amlogic["stock_hashboard_selectors"] == ["BHB42601"]
    assert "AMLCtrl_BHB42601" in amlogic["proof_ceiling"]
    assert amlogic["source_artifacts"] == stock["source_artifacts"]
    assert not rows[amlogic_target]["dcentos_installable"]
    amlogic_book, = advisor.advisor_report_for_board_target(amlogic_target)["families"]
    assert amlogic_book["stock_boot_inputs"] == amlogic
    assert not amlogic_book["install_paths"] and not amlogic_book["install_authorized_targets"]


def test_s19_pro_bbctrl_advice_has_its_own_merged_stock_inputs():
    target = "am3-bb-s19pro"
    report = advisor.advisor_report_for_board_target(target)
    book, = report["families"]
    preview = book["stock_boot_inputs"]
    source = "Antminer-S19-Pro-merge-release-20221226124238.bmu"
    assert book["family"] == "bb" and not book["install_paths"] and not book["ssh_access_ladder"]
    assert preview["source_artifacts"] == [source] and "BBCtrl_BHB42XXX" in preview["proof_ceiling"]
    assert split(preview["verify_command"]) == [
        "dcent", "sdcard", "boot-inputs", "verify", "--board-target", target, "--stock-bmu", source,
        "--directory", f"./{target}-stock-boot",
    ]
    rows = {row["board_target"]: row for row in advisor.advisor_families_for_model("Antminer S19 Pro")}
    assert not rows[target]["dcentos_installable"] and rows[target]["ambiguous_model"]
    assert rows[target]["stock_boot_inputs"] == preview
    assert "stock_boot_inputs" not in rows["am2-s19pro"]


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
        "amlogic-s21pro",
        "amlogic-s19k",
    ):
        assert by_target[target]["ota_class"] == "ota_after_unlock_lab", target
        assert by_target[target]["authorizes_execution"] is False, target
    assert by_target["amlogic-s19k"]["install_authorization"] == "lab_only"
    assert by_target["amlogic-s19j"]["ota_class"] == "not_supported_policy_denied"
    assert by_target["amlogic-s19j"]["install_authorization"] == "denied"
    assert by_target["amlogic-s19j"]["authorizes_execution"] is False
    assert by_target["amlogic-t21"]["ota_class"] == "not_supported_policy_denied"


def test_ota_executable_class_stays_singleton_s9(ota_coverage):
    executable = [
        row for row in ota_coverage["rows"] if row["ota_class"] == "ota_executable"
    ]
    # Only S9 may claim full OTA executability. If this pin trips because a
    # new lane genuinely earned the class, update the roadmap scoreboard in
    # the same change — never widen the class definition.
    assert [row["board_target"] for row in executable] == ["am1-s9"]


def test_exact_native_sd_preview_matches_readiness_without_claiming_ota(ota_coverage):
    qualified = [row for row in ota_coverage["rows"] if row["ota_class"] == "native_sd_only"]
    assert {row["board_target"] for row in qualified} == {
        "am1-s15", "am1-t15", "am2-s17e", "am2-t17e", "am2-s19", "am2-s19a", "am2-s19plus", "am2-t19",
    }
    for row in qualified:
        target = row["board_target"]
        assert row["matrix_target"] == target and row["install_authorization"] == "denied"
        assert row["authorizes_execution"] is False
        report = advisor.advisor_report_for_board_target(target)
        assert report["device_contact"] == "none" and report["advisor_authorizes_execution"] is False
        preview = report["families"][0]["signed_native_sd"]
        assert preview["plan_command"] == row["plan_command"]
        assert "isolated ARM startup" in preview["proof_ceiling"]
        candidates = advisor.advisor_families_for_model(row["model"])
        exact = next(candidate for candidate in candidates if candidate["board_target"] == target)
        assert exact["signed_native_sd"] == preview
        assert exact["install_authorization"] == "denied"

    t19 = {entry["board_target"]: entry for entry in advisor.advisor_families_for_model("T19")}
    assert set(t19) == {"am2-t19", "am2-xil-t19", "cv1835-t19"}
    assert all(entry["ambiguous_model"] for entry in t19.values())
    assert "signed_native_sd" not in t19["cv1835-t19"]
    assert "signed_native_sd" not in t19["am2-xil-t19"]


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
