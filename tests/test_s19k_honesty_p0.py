# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""P0 S19k Pro honesty UX — Lead-locked 2026-08-11;
Lead GO 2026-08-12 Track1 → tryable_beta.

Covers dual-track labels, locked flags, aliases, Homer lab banner,
BHB allowlist/refuse, and customer-facing planner≠stock_go.
"""

from __future__ import annotations

import argparse

import pytest

from dcent_toolbox.core.s19k_honesty import (
    BHB56_S19K_ALLOWLIST,
    BHB68603_REFUSE,
    LAB_ONLY_BANNER,
    ROUTE_STATUS_PLANNER,
    ROUTE_STATUS_STOCK_GO,
    ROUTE_STATUS_TRYABLE_BETA,
    TRACK1_ALIAS,
    TRACK1_CANONICAL_ROUTE,
    TRACK2_ALIAS,
    TRACK2_CANONICAL_ROUTE,
    classify_bhb56_sku,
    coarse_board_family,
    is_s19k_board_target,
    resolve_s19k_route_alias,
    s19k_customer_facing_label,
    s19k_doctor_footer_lines,
    s19k_homer_overlay,
    s19k_honesty_flags,
)


# ── flags / tracks ───────────────────────────────────────────────────────────
def test_track1_braiins_locked_flags():
    flags = s19k_honesty_flags(
        board_target="amlogic-s19k",
        firmware="braiinsos",
        board_family="amlogic",
    )
    assert flags.customer_writable is False
    assert flags.flash_allowed is False
    assert flags.mining_claimed is False
    assert flags.route_status == ROUTE_STATUS_TRYABLE_BETA
    assert flags.route_status != ROUTE_STATUS_STOCK_GO
    assert flags.track == "track1_braiins"
    assert flags.canonical_route_id == TRACK1_CANONICAL_ROUTE
    assert flags.route_alias == TRACK1_ALIAS
    assert flags.board_family == "aml"
    assert flags.asic == "BM1366"
    assert LAB_ONLY_BANNER in flags.customer_facing_label
    assert "tryable_beta" in flags.customer_facing_label
    assert "not customer" in flags.customer_facing_label.lower() or "not stock" in flags.customer_facing_label.lower()


def test_track2_stock_is_planner_never_stock_go():
    flags = s19k_honesty_flags(
        board_target="amlogic-s19k",
        firmware="stock",
        planner_outcome="supported",
    )
    assert flags.route_status == ROUTE_STATUS_PLANNER
    assert flags.route_status != ROUTE_STATUS_STOCK_GO
    assert flags.flash_allowed is False
    assert flags.customer_writable is False
    label = flags.customer_facing_label.lower()
    assert "never stock_go" in label
    assert "planner" in label
    assert "lab" in label


def test_customer_facing_ignores_planner_supported_as_stock_go():
    label = s19k_customer_facing_label(
        track="track2_stock", planner_outcome="supported"
    )
    assert "never stock_go" in label
    assert "planner" in label


# ── aliases ──────────────────────────────────────────────────────────────────
def test_additive_aliases_resolve_without_renaming():
    assert resolve_s19k_route_alias(TRACK1_ALIAS) == TRACK1_CANONICAL_ROUTE
    assert resolve_s19k_route_alias(TRACK2_ALIAS) == TRACK2_CANONICAL_ROUTE
    # Canonical ids pass through unchanged.
    assert resolve_s19k_route_alias(TRACK1_CANONICAL_ROUTE) == TRACK1_CANONICAL_ROUTE
    assert resolve_s19k_route_alias(TRACK2_CANONICAL_ROUTE) == TRACK2_CANONICAL_ROUTE


def test_route_registry_find_alias():
    from dcent_toolbox.core.route_registry import find_route_by_id, list_route_aliases

    aliases = list_route_aliases()
    assert aliases[TRACK1_ALIAS] == TRACK1_CANONICAL_ROUTE
    assert aliases[TRACK2_ALIAS] == TRACK2_CANONICAL_ROUTE
    row = find_route_by_id(TRACK1_ALIAS)
    assert row is not None
    assert row.route_id == TRACK1_CANONICAL_ROUTE
    row2 = find_route_by_id(TRACK2_ALIAS)
    assert row2 is not None
    assert row2.route_id == TRACK2_CANONICAL_ROUTE


# ── board family coarse ──────────────────────────────────────────────────────
@pytest.mark.parametrize(
    "family,target,expect",
    [
        ("amlogic", "amlogic-s19k", "aml"),
        ("am3-aml", "am3-s19k", "aml"),
        ("cvitek", "cv1835-s19kpro", "cv"),
        ("zynq", "am2-s19jpro-zynq", "xil"),
        ("", "", "unknown"),
    ],
)
def test_coarse_board_family(family, target, expect):
    assert coarse_board_family(family, target) == expect


def test_is_s19k_board_target():
    assert is_s19k_board_target("amlogic-s19k")
    assert is_s19k_board_target("am3-s19k")
    assert is_s19k_board_target("cv1835-s19kpro")
    assert not is_s19k_board_target("amlogic-s21")
    assert not is_s19k_board_target("am2-s19jpro-zynq")


# ── BHB allowlist / refuse (un-fuse S19k=S21) ────────────────────────────────
def test_bhb5690x_allowlist():
    assert BHB56_S19K_ALLOWLIST == {"BHB56902", "BHB56903"}
    for sku in sorted(BHB56_S19K_ALLOWLIST):
        d = classify_bhb56_sku(sku)
        assert d["allowed"] is True
        assert d["refused"] is False
        assert d["asic_claim"] == "BM1366"
        assert d["identity_authority"] is False
        assert "complete count/address/EEPROM profile" in d["reason"]
    for unheld in ("BHB56901", "BHB56906", "BHB56907"):
        assert classify_bhb56_sku(unheld)["allowed"] is False


def test_bhb68603_refused():
    d = classify_bhb56_sku(BHB68603_REFUSE)
    assert d["refused"] is True
    assert d["allowed"] is False


def test_umbrella_bhb56xx_not_positive_identity():
    d = classify_bhb56_sku("BHB56xx")
    assert d["allowed"] is False
    assert "umbrella" in d["reason"].lower() or "not positive" in d["reason"].lower()


# ── Homer / --simple ─────────────────────────────────────────────────────────
def test_homer_overlay_lab_only_not_blank_unsupported():
    overlay = s19k_homer_overlay("amlogic-s19k")
    assert LAB_ONLY_BANNER in overlay["banner"]
    assert LAB_ONLY_BANNER in overlay["headline"]
    assert "unsupported" not in overlay["headline"].lower()
    assert overlay["honesty"]["flash_allowed"] is False
    assert "You are mining" not in overlay["terminal_step_title"]
    assert overlay["honesty"]["mining_claimed"] is False


def test_build_homer_plan_s19k_lab_banner():
    from dcent_toolbox.core.install_ux import build_homer_plan

    plan = build_homer_plan("amlogic-s19k")
    assert plan.lab_only_banner == LAB_ONLY_BANNER
    assert plan.honesty_gates
    assert any("flash_allowed=false" in g for g in plan.honesty_gates)
    assert plan.steps[-1].title != "You are mining"
    assert "lab" in plan.risk_warning.lower()
    d = plan.to_dict()
    assert d["customer_writable"] is False
    assert d["flash_allowed"] is False
    assert d["route_status"] in {ROUTE_STATUS_TRYABLE_BETA, ROUTE_STATUS_PLANNER}
    rendered = "\n".join(plan.render_lines())
    assert LAB_ONLY_BANNER in rendered
    assert "not supported" not in plan.headline.lower() or "lab only" in plan.headline.lower()
    assert plan.s19k_honesty.get("track") == "unknown"
    assert TRACK1_CANONICAL_ROUTE not in plan.next_action


def test_homer_overlay_braiins_names_track1():
    overlay = s19k_homer_overlay("amlogic-s19k", firmware="braiinsos")
    assert overlay["honesty"]["track"] == "track1_braiins"
    assert overlay["honesty"]["flash_allowed"] is False
    assert TRACK1_CANONICAL_ROUTE in overlay["next_action"]
    assert "--plan" in overlay["next_action"]
    assert "--yes" not in overlay["next_action"]


def test_build_homer_plan_s19k_braiins_names_track1_route():
    from dcent_toolbox.core.install_ux import build_homer_plan

    plan = build_homer_plan("amlogic-s19k", firmware="braiinsos")
    assert plan.s19k_honesty.get("track") == "track1_braiins"
    assert plan.s19k_honesty.get("route_status") == ROUTE_STATUS_TRYABLE_BETA
    assert TRACK1_CANONICAL_ROUTE in plan.next_action
    assert "--plan" in plan.next_action
    assert "--yes" not in plan.next_action
    assert plan.s19k_honesty.get("flash_allowed") is False


def test_install_simple_cli_s19k_json(capsys):
    from dcent_toolbox.cli.commands import install
    from rich.console import Console
    import json

    ns = argparse.Namespace(
        simple=True, board="am3-s19k", assume_offline=False, output_format="json"
    )
    install._handle_simple_plan(ns, Console(), "json")
    d = json.loads(capsys.readouterr().out)
    assert d.get("lab_only_banner") == LAB_ONLY_BANNER or LAB_ONLY_BANNER in d.get(
        "headline", ""
    )
    assert d.get("flash_allowed") is False
    assert d.get("customer_writable") is False


def test_plan_s19k_aml_stock_names_track2_and_blocks_write():
    from pathlib import Path

    from dcent_toolbox.core.device_capabilities import (
        build_capability_profile,
        load_observations_from_path,
    )
    from dcent_toolbox.core.s19k_honesty import plan_s19k_aml_dcentos_install

    fixture = Path(__file__).resolve().parent / "fixtures" / "capability_s19k_soc_amlogic.json"
    obs = load_observations_from_path(str(fixture))
    profile = build_capability_profile(obs)
    plan = plan_s19k_aml_dcentos_install(obs, profile=profile)
    assert plan.board_target == "amlogic-s19k"
    assert plan.package_target == "am3-s19k"
    assert plan.asic == "BM1366"
    assert plan.track == "track2_stock"
    assert plan.route_id == TRACK2_CANONICAL_ROUTE
    assert "dcentos-sysupgrade-am3-s19k.tar" in plan.expected_filenames
    assert "--plan" in plan.plan_command
    assert "--yes" not in plan.plan_command
    assert "https://" not in plan.plan_command
    assert plan.execution_allowed is False
    assert plan.customer_writable is False
    assert plan.not_s21 is True
    assert plan.not_cv1835 is True
    assert plan.write_block
    assert plan.prepare_strategy == "s19k-aml-access-evidence-gap"
    assert plan.os_contract["clear_for_flash"] is False
    assert plan.os_contract["rootfs_offset"] == "0x05100000"
    assert plan.os_contract["gpio437_safe_off"] == 1
    assert plan.os_contract["firstboot_is_not_recover_to_stock"] is True
    assert "am3-s19kpro" in plan.os_contract["config_board_target_aliases"]
    assert plan.os_contract["live_identity_schema"] == "dcentos.s19k-braiins-live-identity/v2"
    assert plan.os_contract["runtime_receipt_schema"] == "dcentos.s19k-tmp-runtime/v5"
    assert plan.os_contract["persistent_identity_mutation"] is False


def test_plan_s19k_aml_braiins_names_track1_tmp_helper():
    from pathlib import Path

    from dcent_toolbox.core.device_capabilities import (
        build_capability_profile,
        load_observations_from_path,
    )
    from dcent_toolbox.core.s19k_honesty import plan_s19k_aml_dcentos_install

    fixture = Path(__file__).resolve().parent / "fixtures" / "capability_s19k_braiins_aml.json"
    obs = load_observations_from_path(str(fixture))
    plan = plan_s19k_aml_dcentos_install(obs, profile=build_capability_profile(obs))
    assert plan.route_id == TRACK1_CANONICAL_ROUTE
    assert plan.track == "track1_braiins"
    assert plan.status == ROUTE_STATUS_TRYABLE_BETA
    assert plan.host_helper == "scripts/dcentrald_s19k_tmp_deploy.sh"
    assert "--plan" in plan.plan_command
    assert "--yes" not in plan.plan_command
    assert plan.execution_allowed is False
    assert "s21" not in plan.route_id


def test_plan_s19k_aml_refuses_cv_and_s21_and_model_only():
    from dcent_toolbox.core.device_capabilities import (
        build_capability_profile,
        observations_from_mapping,
    )
    from dcent_toolbox.core.s19k_honesty import plan_s19k_aml_dcentos_install

    cv = plan_s19k_aml_dcentos_install(
        observations_from_mapping({"board_target": "cv1835-s19kpro", "model": "S19k Pro"})
    )
    assert cv.status == "refused"
    assert cv.execution_allowed is False
    assert cv.route_id == ""
    s21 = plan_s19k_aml_dcentos_install(
        observations_from_mapping({"board_target": "amlogic-s21", "model": "Antminer S21"})
    )
    assert s21.status == "refused"
    assert "S21" in s21.reason
    model = plan_s19k_aml_dcentos_install(
        observations_from_mapping({"model": "Antminer S19k Pro"})
    )
    assert model.status == "incomplete"
    assert model.route_id == ""
    assert model.board_target == ""
    live = plan_s19k_aml_dcentos_install(
        observations_from_mapping(
            {
                "board_target": "am3-s19kpro",
                "board_family": "amlogic",
                "model": "Antminer S19k Pro",
            }
        )
    )
    assert live.status != "incomplete"
    assert live.package_target == "am3-s19k"
    assert live.execution_allowed is False
    assert live.os_contract["clear_for_flash"] is False


def test_install_simple_from_facts_emits_s19k_aml_install(capsys):
    from pathlib import Path

    from dcent_toolbox.cli.commands import install
    from rich.console import Console
    import json

    fixture = Path(__file__).resolve().parent / "fixtures" / "capability_s19k_soc_amlogic.json"
    ns = argparse.Namespace(
        simple=True,
        board=None,
        from_facts=str(fixture),
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    aml = payload["s19k_aml_install"]
    assert aml["board_target"] == "amlogic-s19k"
    assert aml["route_id"] == TRACK2_CANONICAL_ROUTE
    assert aml["execution_allowed"] is False
    assert aml["customer_writable"] is False
    assert "--yes" not in aml["plan_command"]
    assert "https://github.com" not in json.dumps(payload)


def test_install_simple_from_braiins_facts_names_track1_homer(capsys):
    from pathlib import Path

    from dcent_toolbox.cli.commands import install
    from rich.console import Console
    import json

    fixture = Path(__file__).resolve().parent / "fixtures" / "capability_s19k_braiins_aml.json"
    ns = argparse.Namespace(
        simple=True,
        board=None,
        from_facts=str(fixture),
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["s19k_honesty"]["track"] == "track1_braiins"
    assert payload["s19k_aml_install"]["track"] == "track1_braiins"
    next_action = payload.get("next_action") or ""
    assert TRACK1_CANONICAL_ROUTE in next_action
    assert "--plan" in next_action
    assert "--yes" not in next_action
    assert payload.get("flash_allowed") is False


def test_inspect_s19k_track1_helper_is_tmp_only_no_flash():
    from dcent_toolbox.core.s19k_honesty import (
        inspect_s19k_track1_helper,
        resolve_s19k_track1_helper,
    )

    path = resolve_s19k_track1_helper()
    assert path is not None
    assert path.name == "dcentrald_s19k_tmp_deploy.sh"
    inspect = inspect_s19k_track1_helper(path)
    assert inspect["present"] is True
    assert inspect["static_ok"] is True
    assert inspect["execution_allowed"] is False
    assert inspect["sha256"]
    assert inspect["blockers"] == []


def test_route_explain_only_track1_includes_helper(capsys):
    from dcent_toolbox.cli.commands import install
    from rich.console import Console
    import json

    ns = argparse.Namespace(
        route="braiins-ssh-tmp",
        explain_only=True,
        output_format="json",
    )
    install._handle_route_explain_only(ns, Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["execution_allowed"] is False
    aml = payload["s19k_aml_install"]
    assert aml["route_id"] == TRACK1_CANONICAL_ROUTE
    assert aml["board_target"] == "amlogic-s19k"
    assert aml["helper"]["present"] is True
    assert aml["helper"]["static_ok"] is True
    assert aml["helper"]["execution_allowed"] is False
    assert aml["execution_allowed"] is False
    assert "s21" not in aml["route_id"]
    assert "https://github.com" not in json.dumps(payload)


def test_install_cli_track1_is_never_password_dry_run_ready():
    from dcent_toolbox.cli.commands import install
    from dcent_toolbox.core.installer import InstallPlan
    from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake

    plan = InstallPlan(
        miner=Miner(
            ip="203.0.113.88",
            make=MinerMake.BITMAIN,
            firmware=FirmwareType.BRAIINSOS,
        ),
        method=None,
        source_firmware="braiinsos",
        board_target="amlogic-s19k",
        board_family="amlogic",
        planner_outcome="runtime-only",
        route_id=TRACK1_CANONICAL_ROUTE,
        s19k_aml_install={
            "track": "track1_braiins",
            "host_helper": "scripts/dcentrald_s19k_tmp_deploy.sh",
            "flash_allowed": False,
        },
    )
    assert install._install_state_for_plan(plan) == install.INSTALL_STATE_NOT_READY
    stage = install._install_stage_fields_for_plan(plan)
    assert "--yes" not in stage["next_action"]
    assert "dcentrald_s19k_tmp_deploy.sh" in stage["next_action"]
    assert "dry_run_ready" not in stage["next_action"]


def test_wizard_bundle_uses_s19k_aml_install_plan():
    from dcent_toolbox.core.wizard_identity import profile_bundle_for_target

    bundle = profile_bundle_for_target(
        "203.0.113.78",
        {
            "model": "Antminer S19k Pro",
            "soc": "amlogic",
            "firmware": "stock",
            "ssh_port_open": True,
        },
    )
    aml = bundle["s19k_aml_install"]
    assert aml["board_target"] == "amlogic-s19k"
    assert aml["route_id"] == TRACK2_CANONICAL_ROUTE
    assert bundle["next_action"] == aml["plan_command"]
    assert bundle["execution_allowed"] is False
    assert "--yes" not in bundle["next_action"]


# ── doctor footer ────────────────────────────────────────────────────────────
def test_doctor_footer_board_family_before_advice():
    lines = s19k_doctor_footer_lines(
        target_ip="203.0.113.78",
        board_family="amlogic",
        board_target="amlogic-s19k",
        firmware="braiinsos",
    )
    assert lines
    assert "board_family=aml" in lines[0]
    assert any("Track1" in ln or "tryable_beta" in ln for ln in lines)
    joined_flags = "\n".join(lines).lower()
    assert "tryable beta" in joined_flags or "tryable_beta" in joined_flags
    assert "not customer" in joined_flags or "not stock" in joined_flags
    joined = "\n".join(lines).lower()
    assert "password" in joined and "dry-run" in joined
    assert "dcentrald.toml" in joined
    assert "mining" in joined


def test_doctor_footer_branches_cv():
    lines = s19k_doctor_footer_lines(
        target_ip="203.0.113.1",
        board_family="cvitek",
        board_target="cv1835-s19kpro",
        firmware="stock",
    )
    assert any("CV branch" in ln for ln in lines)


# ── flash readiness row ──────────────────────────────────────────────────────
def test_flash_readiness_s19k_honesty_fields():
    from dcent_toolbox.core.flash_readiness import build_flash_readiness

    rows = [
        r
        for r in build_flash_readiness()
        if r.board_target == "amlogic-s19k"
    ]
    assert rows, "expected amlogic-s19k flash readiness row"
    row = rows[0]
    assert row.customer_writable is False
    assert row.flash_allowed is False
    assert row.mining_claimed is False
    assert row.route_status in {ROUTE_STATUS_TRYABLE_BETA, ROUTE_STATUS_PLANNER}
    assert any("braiins-ssh-tmp" in a for a in row.route_aliases)
    d = row.to_dict()
    assert d["flash_allowed"] is False
    # Must not present as customer stock_go
    assert d.get("route_status") != ROUTE_STATUS_STOCK_GO


# ── assess overlay ───────────────────────────────────────────────────────────
def test_amlogic_assess_s19k_honesty_overlay():
    from dcent_toolbox.core.amlogic_package_evidence import assess_amlogic_package_model
    from dcent_toolbox.core.s19k_honesty import merge_honesty_into_dict

    base = assess_amlogic_package_model("S19k Pro").to_dict()
    flags = s19k_honesty_flags(
        board_target="amlogic-s19k",
        firmware="stock",
        route_id=TRACK2_ALIAS,
        planner_outcome="supported",
    )
    payload = merge_honesty_into_dict(base, flags)
    assert payload["customer_writable"] is False
    assert payload["flash_allowed"] is False
    assert payload["route_status"] == ROUTE_STATUS_PLANNER
    assert payload["route_status"] != ROUTE_STATUS_STOCK_GO


# ── identity guidance ────────────────────────────────────────────────────────
def test_identity_never_teaches_dcentrald_toml_platform():
    flags = s19k_honesty_flags(board_target="amlogic-s19k", firmware="braiinsos")
    assert "dcentos.s19k-braiins-live-identity/v2" in flags.identity_guidance
    assert "dcentrald.toml" in flags.identity_guidance
    assert "[platform]" in flags.identity_guidance
    assert "not physical identity" in flags.identity_guidance
    assert "Never stamp or rewrite /etc/dcentos" in flags.identity_guidance


# ── S21 routes must remain distinct ──────────────────────────────────────────
def test_s21_not_classified_as_s19k():
    assert not is_s19k_board_target("amlogic-s21")
    assert not is_s19k_board_target("amlogic-s21pro")
    from dcent_toolbox.core.install_ux import build_homer_plan

    plan = build_homer_plan("amlogic-s21")
    # S21 does not get the S19k lab overlay banner field populated by S19k helper
    assert plan.lab_only_banner == ""
