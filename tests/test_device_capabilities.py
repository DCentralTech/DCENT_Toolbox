# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Capability profile — fail-closed identity for the North Star install flow."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from dcent_toolbox.core.device_capabilities import (
    STATUS_AMBIGUOUS,
    STATUS_BETA,
    STATUS_EXPERIMENTAL,
    STATUS_INCOMPLETE,
    _family_from_soc,
    build_capability_profile,
    hardware_identity_from_miner,
    observations_from_mapping,
    observations_from_miner,
    soc_from_evidence,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PlatformProfile


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_am2.json"


def _profile(**fields):
    return build_capability_profile(observations_from_mapping(fields))


def test_s9_model_resolves_uniquely_to_am1():
    profile = _profile(model="Antminer S9", firmware="stock")
    assert profile.board_target == "am1-s9"
    assert profile.board_family == "am1"
    assert profile.status == STATUS_BETA
    assert profile.install["recommended_method"] == "network-ota"
    assert profile.confidence == "high"
    assert profile.homer is not None
    assert profile.homer.recommended_method == "network-ota"


def test_s19j_pro_model_alone_is_ambiguous():
    profile = _profile(model="Antminer S19j Pro")
    assert profile.status == STATUS_AMBIGUOUS
    assert profile.board_target == ""
    assert profile.homer is None
    families = set(profile.candidate_board_families)
    assert {"am2", "am3-bb", "cv1835"} <= families or len(families) > 1
    assert "am2-s19jpro-zynq" in profile.candidate_board_targets
    assert profile.compatible_dcentos_targets == ()
    assert profile.next_action["kind"] == "observe"
    assert "will not guess" in profile.headline


def test_s19j_pro_plus_am2_family_selects_zynq_install_target():
    profile = _profile(model="Antminer S19j Pro", board_family="am2", firmware="stock")
    assert profile.board_target == "am2-s19jpro-zynq"
    assert profile.board_family == "am2"
    assert profile.status == STATUS_EXPERIMENTAL
    assert profile.asic == "BM1362"


def test_s21_model_alone_is_ambiguous_and_not_s19k():
    profile = _profile(model="Antminer S21")
    assert profile.status == STATUS_AMBIGUOUS
    assert "amlogic-s19k" not in profile.candidate_board_targets
    assert "amlogic-s21" in profile.candidate_board_targets


def test_s19k_plus_amlogic_is_lab_only_not_s21():
    profile = _profile(model="Antminer S19k Pro", board_family="amlogic")
    assert profile.board_target == "amlogic-s19k"
    assert profile.asic == "BM1366"
    assert profile.status == STATUS_EXPERIMENTAL
    assert profile.customer_writable is False
    assert profile.flash_allowed is False
    assert "s21" not in profile.board_target
    assert profile.homer is not None
    assert "not customer" in profile.headline.lower() or "lab" in profile.headline.lower()
    assert profile.homer.s19k_honesty.get("track") == "unknown"
    assert "braiinsos-amlogic-s19k-runtime" not in (
        profile.next_action.get("command") or ""
    )


def test_s19k_braiins_capability_names_track1_plan():
    profile = _profile(
        ip="203.0.113.88",
        model="Antminer S19k Pro",
        board_family="amlogic",
        firmware="braiinsos",
        ssh_authenticated=True,
        ssh_port_open=True,
        ports=[80, 22, 4028],
    )
    assert profile.board_target == "amlogic-s19k"
    assert profile.asic == "BM1366"
    assert profile.firmware == "braiinsos"
    assert profile.customer_writable is False
    assert profile.flash_allowed is False
    assert profile.homer is not None
    assert profile.homer.s19k_honesty.get("track") == "track1_braiins"
    command = profile.next_action["command"]
    assert profile.next_action["kind"] == "install-plan"
    assert "braiinsos-amlogic-s19k-runtime" in command
    assert "203.0.113.88" in command
    assert "--plan" in command
    assert "--yes" not in command


def test_bhb56903_forces_amlogic_s19k():
    profile = _profile(model="S19k Pro", sku="BHB56903")
    assert profile.board_target == "amlogic-s19k"
    assert profile.asic == "BM1366"
    assert profile.board_family == "amlogic"


def test_bhb68603_is_refused_on_s19k_shaped_facts():
    profile = _profile(model="S19k Pro", sku="BHB68603")
    assert profile.board_target == ""
    assert profile.blockers
    assert any("BHB686" in item for item in profile.blockers)


def test_umbrella_bhb56xx_is_not_positive_identity():
    profile = _profile(model="S19k Pro", sku="BHB56xx")
    assert profile.status == STATUS_AMBIGUOUS
    assert profile.board_target == ""


def test_stock_xilinx_without_ssh_asks_for_unlock_plan():
    profile = _profile(
        ip="203.0.113.20",
        model="Antminer S9",
        firmware="stock",
        ssh_authenticated=False,
        ssh_port_open=False,
        ports=[80, 4028],
    )
    assert profile.access_prep["needed"] is True
    assert profile.access_prep["strategy"] == "stock-ssh-enable"
    assert profile.next_action["kind"] == "unlock-plan"
    assert "unlock" in profile.next_action["command"]
    assert "--yes" not in profile.next_action["command"]


def test_stock_amlogic_does_not_recommend_generic_unlock():
    profile = _profile(
        ip="203.0.113.78",
        model="S19k Pro",
        board_family="amlogic",
        firmware="stock",
        ssh_authenticated=False,
    )
    assert profile.access_prep["strategy"] == "s19k-aml-access-evidence-gap"
    assert "amlogic-unlock" not in profile.access_prep["command"]
    assert "board-advisor --board-target am3-s19k" in profile.access_prep["command"]
    assert "unlock 203.0.113.78 --plan" not in profile.access_prep["command"]
    assert profile.recovery["usb-otg"]["classification"] == "Detect-Only"
    assert "No exact S19k A113D USB-OTG recovery executor" in profile.recovery["usb-otg"]["reason"]


def test_authenticated_ssh_skips_access_prep():
    profile = _profile(
        ip="203.0.113.20",
        board_target="am1-s9",
        firmware="braiinsos",
        ssh_authenticated=True,
        ssh_user="root",
    )
    assert profile.access_prep["needed"] is False
    assert profile.access_prep["strategy"] == "none"
    assert profile.next_action["kind"] == "install-plan"


def test_soc_zynq7020_disambiguates_s19j_pro():
    profile = _profile(model="S19j Pro", soc="xc7z020")
    assert profile.board_target == "am2-s19jpro-zynq"
    assert profile.board_family == "am2"


def test_conflicting_family_and_soc_is_a_blocker():
    profile = _profile(model="S19j Pro", board_family="amlogic", soc="zynq7020")
    assert profile.blockers
    assert any("conflicts" in item for item in profile.blockers)
    assert profile.board_target == ""
    assert profile.status in {STATUS_INCOMPLETE, STATUS_AMBIGUOUS}
    assert profile.confidence == "low"
    assert profile.homer is None


def test_empty_facts_are_incomplete_not_a_guess():
    profile = _profile()
    assert profile.status == STATUS_INCOMPLETE
    assert profile.board_target == ""
    assert profile.homer is None


def test_lookup_by_model_first_match_is_not_used_for_s9_siblings():
    # Generation representative_models list S9i/S9j on the same row as S9.
    # The capability engine must still pick am1-s9 for "Antminer S9".
    profile = _profile(model="Antminer S9")
    assert profile.board_target == "am1-s9"
    assert "am1-s9i" not in profile.candidate_board_targets
    assert "am1-s9j" not in profile.candidate_board_targets


def test_detector_model_heuristic_does_not_become_high_confidence_amlogic():
    from dcent_toolbox.core.detector import _sync_platform_basics

    miner = Miner(
        ip="203.0.113.25",
        make=MinerMake.BITMAIN,
        model="Antminer S19j Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 4028],
        platform=PlatformProfile(),
    )
    _sync_platform_basics(miner)
    assert miner.platform.board_family in ("", "unknown")
    assert miner.platform.board_target == ""
    assert miner.platform.board_target != "Antminer S19j Pro"
    profile = build_capability_profile(observations_from_miner(miner))
    assert profile.status == STATUS_AMBIGUOUS
    assert profile.board_target == ""
    assert profile.board_family == ""
    assert profile.confidence == "low"
    assert profile.access_prep["strategy"] == "unknown"
    assert "amlogic-unlock" not in profile.access_prep["command"]


def test_ssh_available_is_not_authenticated():
    profile = _profile(
        ip="203.0.113.20",
        board_target="am1-s9",
        firmware="stock",
        ssh_available=True,
        ssh_port_open=True,
    )
    assert profile.access_prep["needed"] is True
    assert profile.access_prep["strategy"] == "stock-ssh-enable"
    assert "--plan" in profile.next_action["command"] or profile.next_action["kind"] == "unlock-plan"


def test_s21_plus_bhb56903_is_refused():
    profile = _profile(model="Antminer S21", sku="BHB56903")
    assert profile.board_target == ""
    assert profile.blockers
    assert any("S21" in item or "BM1366" in item for item in profile.blockers)


def test_board_alias_am2_s19j_resolves_to_zynq_install_target():
    profile = _profile(board_target="am2-s19j")
    assert profile.board_target == "am2-s19jpro-zynq"
    assert profile.asic == "BM1362"
    assert profile.status == STATUS_EXPERIMENTAL


def test_from_facts_am2_plus_conflicting_board_flag_does_not_resolve():
    profile = _profile(
        model="Antminer S19j Pro",
        board_family="am2",
        board_target="amlogic-s21",
        firmware="stock",
    )
    assert profile.board_target == ""
    assert profile.blockers


def test_s19j_plus_does_not_collapse_to_s19j_pro_amlogic():
    profile = _profile(model="Antminer S19j+", board_family="amlogic")
    assert profile.board_target != "amlogic-s19j"


def test_install_plan_command_is_always_plan_only():
    profile = _profile(board_target="am1-s9", firmware="braiinsos", ssh_authenticated=True)
    assert profile.next_action["kind"] == "install-plan"
    assert "--plan" in profile.next_action["command"]
    assert "--yes" not in profile.next_action["command"]


def test_family_from_soc_amlogic_token_is_amlogic_not_empty():
    assert _family_from_soc("amlogic") == "amlogic"
    assert _family_from_soc("A113D") == "amlogic"
    assert _family_from_soc("zynq") == ""
    assert _family_from_soc("zynq7020") == "am2"
    assert _family_from_soc("xc7z010") == "am1"


def test_soc_from_evidence_reads_ssh_soc_token():
    assert soc_from_evidence(["ssh:soc=amlogic", "http"]) == "amlogic"
    assert soc_from_evidence(["guess:ports=80"]) == ""


def test_observations_from_miner_keeps_ssh_amlogic_on_s19k():
    miner = Miner(
        ip="203.0.113.78",
        make=MinerMake.BITMAIN,
        model="Antminer S19k Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 22, 4028],
        platform=PlatformProfile(
            board_family="amlogic",
            evidence=["ssh:soc=amlogic"],
        ),
    )
    hw_family, soc = hardware_identity_from_miner(miner)
    assert hw_family == "amlogic"
    assert soc == "amlogic"
    obs = observations_from_miner(miner)
    assert obs.board_family == "amlogic"
    assert obs.soc == "amlogic"
    assert obs.board_target == ""
    profile = build_capability_profile(obs)
    assert profile.status == STATUS_EXPERIMENTAL
    assert profile.board_target == "amlogic-s19k"
    assert profile.board_family == "amlogic"
    assert profile.asic == "BM1366"
    assert profile.customer_writable is False
    assert profile.flash_allowed is False
    assert "s21" not in profile.board_target
    assert profile.access_prep["strategy"] == "s19k-aml-access-evidence-gap"
    assert "--yes" not in (profile.next_action.get("command") or "")
    assert "https://" not in (profile.next_action.get("command") or "")


def test_observations_from_miner_generic_zynq_is_not_am2():
    miner = Miner(
        ip="203.0.113.25",
        make=MinerMake.BITMAIN,
        model="Antminer S19j Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 22, 4028],
        platform=PlatformProfile(
            board_family="am2",
            evidence=["ssh:soc=zynq"],
        ),
    )
    hw_family, soc = hardware_identity_from_miner(miner)
    assert hw_family == ""
    assert soc == "zynq"
    obs = observations_from_miner(miner)
    assert obs.board_family == ""
    assert obs.soc == "zynq"
    profile = build_capability_profile(obs)
    assert profile.status == STATUS_AMBIGUOUS
    assert profile.board_target == ""
    assert profile.board_family == ""
    assert "am2-s19jpro-zynq" in profile.candidate_board_targets
    assert "amlogic-s19j" in profile.candidate_board_targets


def test_s21_soc_amlogic_is_not_s19k():
    profile = _profile(model="Antminer S21", soc="amlogic", firmware="stock")
    assert profile.board_target == "amlogic-s21"
    assert "s19k" not in profile.board_target
    assert profile.customer_writable is not True


def test_s19j_soc_zynq_stays_ambiguous():
    profile = _profile(model="Antminer S19j Pro", soc="zynq", firmware="stock")
    assert profile.status == STATUS_AMBIGUOUS
    assert profile.board_target == ""


def test_observations_from_miner_ignore_unknown_platform_defaults():
    miner = Miner(
        ip="10.0.0.8",
        make=MinerMake.BITMAIN,
        model="Antminer S19j Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 22, 4028],
        platform=PlatformProfile(),
    )
    profile = build_capability_profile(observations_from_miner(miner))
    assert profile.status == STATUS_AMBIGUOUS
    assert profile.board_target == ""


def test_install_simple_from_facts_model_only_s19jpro_is_ambiguous(capsys):
    from dcent_toolbox.cli.commands import install

    fixture = Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_model_only.json"
    ns = argparse.Namespace(
        simple=True,
        board=None,
        from_facts=str(fixture),
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, _console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["capability"]["status"] == STATUS_AMBIGUOUS
    assert payload["capability"]["identity"]["board_target"] == ""
    command = payload["capability"]["next_action"]["command"]
    assert "--yes" not in command
    assert "unlock" not in command or "--plan" in command or "--dry-run" in command


def test_install_simple_from_facts_resolves_s19jpro_am2(capsys):
    from dcent_toolbox.cli.commands import install

    ns = argparse.Namespace(
        simple=True,
        board=None,
        from_facts=str(FIXTURE),
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, _console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["capability"]["status"] == STATUS_EXPERIMENTAL
    assert payload["capability"]["identity"]["board_target"] == "am2-s19jpro-zynq"
    assert payload["capability"]["identity"]["asic"] == "BM1362"
    assert payload["recommended_method"] == payload["capability"]["install"]["recommended_method"]


def test_install_simple_board_path_still_emits_homer_and_capability(capsys):
    from dcent_toolbox.cli.commands import install

    ns = argparse.Namespace(
        simple=True,
        board="am1-s9",
        from_facts=None,
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, _console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["recommended_method"] == "network-ota"
    assert payload["capability"]["status"] == STATUS_BETA
    assert payload["capability"]["identity"]["board_target"] == "am1-s9"
    assert payload["capability"]["access_prep"]["needed"] is None
    assert payload["capability"]["next_action"]["kind"] == "install-plan"
    assert "--plan" in payload["capability"]["next_action"]["command"]


def test_detect_capabilities_flag_attaches_profile_without_guessing(capsys):
    from dcent_toolbox.cli.commands import detect
    from dcent_toolbox.core.batch import BatchResult

    miner = Miner(
        ip="192.168.1.10",
        make=MinerMake.BITMAIN,
        model="Antminer S19j Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 4028],
    )
    row = detect._detect_row(
        miner=miner,
        success=True,
        detect_state=detect.DETECT_STATE_FIRMWARE_DETECTED,
        proof_scope=detect.DETECT_PROOF_TARGET_OBSERVED_FIRMWARE_DETECTED,
        detail="Firmware identified as stock.",
    )
    detect._print_detect_rows(
        _console(),
        [BatchResult(miner=miner, success=True, message="stock")],
        [row],
        fmt="json",
        include_capabilities=True,
    )
    envelope = json.loads(capsys.readouterr().out)
    capability = envelope["results"][0]["capability"]
    assert capability["status"] == STATUS_AMBIGUOUS
    assert capability["identity"]["board_target"] == ""


def test_detect_capabilities_s19k_ssh_soc_unique_picks_not_s21(capsys):
    from dcent_toolbox.cli.commands import detect
    from dcent_toolbox.core.batch import BatchResult

    miner = Miner(
        ip="203.0.113.78",
        make=MinerMake.BITMAIN,
        model="Antminer S19k Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 22, 4028],
        platform=PlatformProfile(
            board_family="amlogic",
            evidence=["ssh:soc=amlogic"],
        ),
    )
    row = detect._detect_row(
        miner=miner,
        success=True,
        detect_state=detect.DETECT_STATE_FIRMWARE_DETECTED,
        proof_scope=detect.DETECT_PROOF_TARGET_OBSERVED_FIRMWARE_DETECTED,
        detail="Firmware identified as stock.",
    )
    detect._print_detect_rows(
        _console(),
        [BatchResult(miner=miner, success=True, message="stock")],
        [row],
        fmt="json",
        include_capabilities=True,
    )
    envelope = json.loads(capsys.readouterr().out)
    capability = envelope["results"][0]["capability"]
    assert capability["status"] == STATUS_EXPERIMENTAL
    assert capability["identity"]["board_target"] == "amlogic-s19k"
    assert capability["identity"]["board_family"] == "amlogic"
    assert "s21" not in capability["identity"]["board_target"]
    assert capability["customer_writable"] is False
    command = capability["next_action"]["command"]
    assert "--yes" not in command
    assert "https://" not in command
    assert "ed25519" not in json.dumps(capability).lower()


def test_install_simple_from_facts_s19k_soc_amlogic(capsys):
    from dcent_toolbox.cli.commands import install

    fixture = Path(__file__).resolve().parent / "fixtures" / "capability_s19k_soc_amlogic.json"
    ns = argparse.Namespace(
        simple=True,
        board=None,
        from_facts=str(fixture),
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, _console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["capability"]["status"] == STATUS_EXPERIMENTAL
    assert payload["capability"]["identity"]["board_target"] == "amlogic-s19k"
    assert payload["capability"]["identity"]["asic"] == "BM1366"
    assert payload["capability"]["customer_writable"] is False
    assert payload["prepare"]["strategy"] == "s19k-aml-access-evidence-gap"
    assert payload["prepare"]["state"] == "blocked"
    assert payload["prepare"]["execution_allowed"] is False
    assert payload["first_install"]["status"] in {"evidence-gap", "refused", "unsupported"}
    dumped = json.dumps(payload)
    assert "--yes" not in payload["capability"]["next_action"]["command"]
    assert "https://github.com" not in dumped
    assert "ed25519" not in dumped.lower() or payload["artifact"].get("inspect", {}).get("authority") != "ed25519"


def test_install_simple_from_facts_s19j_soc_zynq_stays_ambiguous(capsys):
    from dcent_toolbox.cli.commands import install

    fixture = Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_soc_zynq.json"
    ns = argparse.Namespace(
        simple=True,
        board=None,
        from_facts=str(fixture),
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, _console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["capability"]["status"] == STATUS_AMBIGUOUS
    assert payload["capability"]["identity"]["board_target"] == ""
    assert payload["prepare"]["state"] in {"observe", "blocked"}


def test_install_simple_from_facts_s21_soc_amlogic_is_not_s19k(capsys):
    from dcent_toolbox.cli.commands import install

    fixture = Path(__file__).resolve().parent / "fixtures" / "capability_s21_soc_amlogic.json"
    ns = argparse.Namespace(
        simple=True,
        board=None,
        from_facts=str(fixture),
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, _console(), "json")
    payload = json.loads(capsys.readouterr().out)
    target = payload["capability"]["identity"]["board_target"]
    assert target == "amlogic-s21"
    assert "s19k" not in target
    assert payload["capability"]["customer_writable"] is not True


def test_wizard_identity_feeds_ssh_soc_into_shared_profile():
    from dcent_toolbox.core.stock_s19_first_install import first_install_write_block
    from dcent_toolbox.core.wizard_identity import (
        install_identity_from_miner,
        profile_bundle_for_target,
    )

    s19k = Miner(
        ip="203.0.113.78",
        make=MinerMake.BITMAIN,
        model="Antminer S19k Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 22, 4028],
        platform=PlatformProfile(
            board_family="amlogic",
            evidence=["ssh:soc=amlogic"],
        ),
    )
    ident = install_identity_from_miner(s19k)
    assert ident["family"] == "amlogic"
    assert ident["soc"] == "amlogic"
    assert ident["board_target"] == ""
    bundle = profile_bundle_for_target("203.0.113.78", ident)
    assert bundle["status"] == STATUS_EXPERIMENTAL
    assert bundle["board_target"] == "amlogic-s19k"
    assert bundle["execution_allowed"] is False
    assert bundle["prepare"]["strategy"] == "s19k-aml-access-evidence-gap"
    assert bundle["prepare"]["state"] == "blocked"
    assert first_install_write_block(
        bundle.get("first_install") or {},
        capability=bundle.get("capability") or {},
        board_target=bundle["board_target"],
    )

    zynq = Miner(
        ip="203.0.113.25",
        make=MinerMake.BITMAIN,
        model="Antminer S19j Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 22, 4028],
        platform=PlatformProfile(
            board_family="am2",
            evidence=["ssh:soc=zynq"],
        ),
    )
    ident_z = install_identity_from_miner(zynq)
    assert ident_z["family"] == ""
    assert ident_z["soc"] == "zynq"
    bundle_z = profile_bundle_for_target("203.0.113.25", ident_z)
    assert bundle_z["status"] == STATUS_AMBIGUOUS
    assert bundle_z["board_target"] == ""


def test_http_xilinx4_evidence_disambiguates_s19j_not_s19k():
    profile = _profile(
        model="Antminer S19j Pro",
        firmware="stock",
        ssh_authenticated=False,
        ssh_port_open=False,
        ports=[80, 4028],
        evidence=["http:/cgi-bin/get_system_info.cgi:xilinx-4"],
    )
    assert profile.board_target == "am2-s19jpro-zynq"
    assert profile.board_family == "am2"
    assert "s19k" not in profile.board_target
    assert profile.access_prep["strategy"] == "stock-ssh-enable"
    assert "--yes" not in (profile.next_action.get("command") or "")
    assert "https://" not in (profile.next_action.get("command") or "")


def test_http_generic_xilinx_does_not_unique_pick_s19k_or_s21():
    profile = _profile(
        model="Antminer S19k Pro",
        firmware="stock",
        evidence=["http:/cgi-bin/get_system_info.cgi:xilinx"],
    )
    assert profile.status == STATUS_AMBIGUOUS
    assert profile.board_target == ""
    assert "s21" not in "".join(profile.candidate_board_targets)


def test_http_xilinx314_with_s9_model_is_am1():
    profile = _profile(
        model="Antminer S9",
        firmware="stock",
        evidence=["http:/cgi-bin/get_system_info.cgi:xilinx-3.14"],
    )
    assert profile.board_target == "am1-s9"
    assert profile.board_family == "am1"


def test_install_simple_from_facts_http_xilinx4_s19j(capsys):
    from dcent_toolbox.cli.commands import install

    fixture = (
        Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_http_xilinx4.json"
    )
    ns = argparse.Namespace(
        simple=True,
        board=None,
        from_facts=str(fixture),
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, _console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["capability"]["identity"]["board_target"] == "am2-s19jpro-zynq"
    assert payload["capability"]["identity"]["board_family"] == "am2"
    assert payload["prepare"]["strategy"] == "stock-ssh-enable"
    assert payload["prepare"]["execution_allowed"] is False
    dumped = json.dumps(payload)
    assert "--yes" not in payload["capability"]["next_action"]["command"]
    assert "https://github.com" not in dumped


def test_s19j_ssh_amlogic_identity_is_not_a_write_path():
    from dcent_toolbox.core.stock_s19_first_install import first_install_write_block
    from dcent_toolbox.core.wizard_identity import (
        install_identity_from_miner,
        profile_bundle_for_target,
        wizard_execute_block,
    )

    miner = Miner(
        ip="203.0.113.26",
        make=MinerMake.BITMAIN,
        model="Antminer S19j Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 22, 4028],
        platform=PlatformProfile(
            board_family="amlogic",
            evidence=["ssh:soc=amlogic"],
        ),
    )
    ident = install_identity_from_miner(miner)
    bundle = profile_bundle_for_target("203.0.113.26", ident)
    assert bundle["board_target"] == "amlogic-s19j"
    assert bundle["status"] == STATUS_EXPERIMENTAL
    assert bundle["execution_allowed"] is False
    reason = first_install_write_block(
        bundle.get("first_install") or {},
        capability=bundle.get("capability") or {},
        board_target=bundle["board_target"],
    )
    assert reason
    blocked = wizard_execute_block(
        {
            "targets": ["203.0.113.26"],
            "shared_profiles": {"203.0.113.26": bundle},
        }
    )
    assert blocked


def _console():
    from rich.console import Console

    return Console()
