"""Unit tests for the Amlogic USB-OTG downgrade-unlock orchestration + CLI.

All offline: no network, no real hardware, no serial/USB, no aml_burn_tool
invocation. These assert the tool-availability detection, eMMC image artifact
validation, the locked-Amlogic fingerprint gate, the proof-ladder roll-up, and
the CLI command's dry-run/confirmation/blocker/JSON-CSV envelope behaviour.
"""

from __future__ import annotations

import argparse
import json
from datetime import date

import pytest

from dcent_toolbox.exploits import amlogic_unlock as orch_mod
from dcent_toolbox.exploits.amlogic_unlock import (
    AML_IMAGE_V2_MAGIC,
    AmlogicUnlockOrchestration,
    BurnToolAvailability,
    ImageValidationCode,
    detect_aml_burn_tool,
    is_locked_amlogic,
    orchestrate_amlogic_unlock,
    validate_emmc_image,
)
from dcent_toolbox.locked_install import (
    LIVE_EXECUTION_BOUNDARY,
    PROOF_BLOCKED,
    PROOF_CONFIRMATION_REQUIRED,
    PROOF_DRY_RUN_READY,
    PROOF_EVIDENCE_GAP,
    PROOF_PLAN_ONLY,
)
from dcent_toolbox.locked_install.amlogic_otg_unlock import OtgSubRail, OtgUnlockVerdict

from dcent_toolbox.cli.commands import amlogic_unlock as cli_mod


# --------------------------------------------------------------------------
# Tool-availability detection
# --------------------------------------------------------------------------


def test_detect_tool_found_via_injected_resolver():
    def fake_which(name):
        return "/usr/bin/aml_burn_tool" if name == "aml_burn_tool" else None

    res = detect_aml_burn_tool(which=fake_which)
    assert res.available is True
    assert res.tool_name == "aml_burn_tool"
    assert res.resolved_path == "/usr/bin/aml_burn_tool"


def test_detect_tool_prefers_first_candidate():
    # Both present → first candidate in the preference list wins.
    res = detect_aml_burn_tool(which=lambda n: f"/x/{n}")
    assert res.available is True
    assert res.tool_name == "aml_burn_tool"  # first candidate


def test_detect_tool_absent_is_not_available():
    res = detect_aml_burn_tool(which=lambda n: None)
    assert res.available is False
    assert res.tool_name == ""
    assert "SD/OTG card-flash" in res.note  # nudges to the no-PC sub-rail


def test_detect_tool_resolver_exception_is_swallowed():
    def boom(name):
        raise RuntimeError("nope")

    res = detect_aml_burn_tool(which=boom)
    assert res.available is False


# --------------------------------------------------------------------------
# eMMC image artifact validation
# --------------------------------------------------------------------------


def _write_image(path, *, size, magic=True):
    data = bytearray(size)
    if magic:
        data[: len(AML_IMAGE_V2_MAGIC)] = AML_IMAGE_V2_MAGIC
    path.write_bytes(bytes(data))
    return str(path)


def test_validate_missing_image():
    res = validate_emmc_image("/no/such/file.img")
    assert res.valid is False
    assert res.code is ImageValidationCode.MISSING


def test_validate_empty_path():
    res = validate_emmc_image("")
    assert res.valid is False
    assert res.code is ImageValidationCode.MISSING


def test_validate_not_a_file(tmp_path):
    d = tmp_path / "adir"
    d.mkdir()
    res = validate_emmc_image(str(d))
    assert res.valid is False
    assert res.code is ImageValidationCode.NOT_A_FILE


def test_validate_too_small(tmp_path):
    p = _write_image(tmp_path / "tiny.img", size=1024, magic=True)
    res = validate_emmc_image(p)
    assert res.valid is False
    assert res.code is ImageValidationCode.TOO_SMALL


def test_validate_bad_magic(tmp_path):
    p = _write_image(tmp_path / "raw.img", size=9 * 1024 * 1024, magic=False)
    res = validate_emmc_image(p)
    assert res.valid is False
    assert res.code is ImageValidationCode.BAD_MAGIC


def test_validate_bad_magic_relaxed_requires_sha256(tmp_path):
    p = _write_image(tmp_path / "raw.img", size=9 * 1024 * 1024, magic=False)
    res = validate_emmc_image(p, require_magic=False)
    assert res.valid is False
    assert res.code is ImageValidationCode.SHA256_REQUIRED


def test_validate_bad_magic_relaxed_with_sha256_passes(tmp_path):
    import hashlib

    p = _write_image(tmp_path / "raw.img", size=9 * 1024 * 1024, magic=False)
    good = hashlib.sha256((tmp_path / "raw.img").read_bytes()).hexdigest()
    res = validate_emmc_image(p, require_magic=False, expected_sha256=good)
    assert res.valid is True
    assert res.code is ImageValidationCode.OK
    assert res.magic_ok is False
    assert res.sha256 == good


def test_validate_good_image_with_magic(tmp_path):
    p = _write_image(tmp_path / "ok.img", size=9 * 1024 * 1024, magic=True)
    res = validate_emmc_image(p)
    assert res.valid is True
    assert res.code is ImageValidationCode.OK
    assert res.magic_ok is True
    assert res.size_bytes == 9 * 1024 * 1024


def test_validate_sha256_match_and_mismatch(tmp_path):
    import hashlib

    p = _write_image(tmp_path / "h.img", size=9 * 1024 * 1024, magic=True)
    good = hashlib.sha256((tmp_path / "h.img").read_bytes()).hexdigest()
    ok = validate_emmc_image(p, expected_sha256=good)
    assert ok.valid is True
    assert ok.sha256 == good

    bad = validate_emmc_image(p, expected_sha256="00" * 32)
    assert bad.valid is False
    assert bad.code is ImageValidationCode.SHA256_MISMATCH


# --------------------------------------------------------------------------
# Locked-Amlogic fingerprint gate
# --------------------------------------------------------------------------


def test_gate_refuses_non_amlogic():
    g = is_locked_amlogic(board_type="zynq", firmware="stock")
    assert g.is_locked_amlogic is False
    assert g.refusal_code == "not_amlogic"


def test_gate_refuses_non_stock_firmware():
    g = is_locked_amlogic(board_type="amlogic", firmware="vnish")
    assert g.is_locked_amlogic is False
    assert g.refusal_code == "not_stock_firmware"


def test_gate_pre_lock_is_not_locked():
    g = is_locked_amlogic(
        board_type="amlogic", firmware="stock", stock_fw_date=date(2023, 1, 1)
    )
    assert g.is_locked_amlogic is False
    assert g.refusal_code == "not_locked"


def test_gate_locked_amlogic_accepted():
    g = is_locked_amlogic(
        board_type="amlogic", firmware="stock", stock_fw_date=date(2024, 7, 1)
    )
    assert g.is_locked_amlogic is True
    assert g.refusal_code == ""


def test_gate_unknown_date_on_stock_amlogic_is_a_target():
    # Unknown date is NOT a refusal — it resolves to EVIDENCE_GAP downstream.
    g = is_locked_amlogic(board_type="amlogic", firmware="stock", stock_fw_date=None)
    assert g.is_locked_amlogic is True


# --------------------------------------------------------------------------
# Top-level orchestration
# --------------------------------------------------------------------------


def _good_image(tmp_path):
    return _write_image(tmp_path / "prelock.img", size=9 * 1024 * 1024, magic=True)


def test_orchestrate_refuses_non_amlogic_fingerprint():
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.1", board_type="bbb", firmware="stock",
        stock_fw_date=date(2024, 7, 1),
    )
    assert orch.proof_ladder_state == PROOF_BLOCKED
    assert orch.gate is not None and orch.gate.refusal_code == "not_amlogic"
    assert orch.plan is None  # never built a plan for a refused fingerprint
    assert orch.device_contact == "none"
    assert orch.ready_to_execute is False


def test_orchestrate_not_locked_is_plan_only_redirect():
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.2", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2023, 1, 1),
    )
    assert orch.proof_ladder_state == PROOF_PLAN_ONLY
    assert orch.ready_to_execute is False


def test_orchestrate_sept2025_is_blocked():
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.3", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2025, 10, 1),
    )
    assert orch.proof_ladder_state == PROOF_BLOCKED
    assert orch.plan is not None
    assert orch.plan.verdict is OtgUnlockVerdict.BLOCKED_USB_FUSED
    assert orch.blockers  # carries the board-swap-only blocker


def test_orchestrate_unknown_date_is_evidence_gap():
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.4", board_type="amlogic", firmware="stock", stock_fw_date=None,
    )
    assert orch.proof_ladder_state == PROOF_EVIDENCE_GAP
    assert orch.ready_to_execute is False


def test_orchestrate_locked_without_image_is_blocked_confirmation():
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.5", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2024, 7, 1),
        recovery_image_path="",  # missing → blocker
        tool_availability=BurnToolAvailability(available=True, tool_name="aml_burn_tool"),
    )
    assert orch.proof_ladder_state == PROOF_CONFIRMATION_REQUIRED
    assert any("no pre-lock recovery image" in b for b in orch.blockers)
    assert orch.ready_to_execute is False


def test_orchestrate_locked_with_bad_image_is_blocked(tmp_path):
    tiny = _write_image(tmp_path / "tiny.img", size=512, magic=True)
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.6", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2024, 7, 1),
        recovery_image_path=tiny,
        tool_availability=BurnToolAvailability(available=True),
    )
    assert orch.proof_ladder_state == PROOF_CONFIRMATION_REQUIRED
    assert any("recovery image invalid" in b for b in orch.blockers)


def test_orchestrate_cross_model_image_is_blocked(tmp_path):
    img = _good_image(tmp_path)
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.7", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2024, 7, 1),
        miner_model="S21", recovery_image_model="S19k Pro",
        recovery_image_path=img,
        tool_availability=BurnToolAvailability(available=True),
    )
    assert any("Cross-model" in b for b in orch.blockers)
    assert orch.ready_to_execute is False


def test_orchestrate_card_flash_does_not_need_tool(tmp_path):
    # No burn_image_parts → SD/OTG card-flash sub-rail → tool absence is OK.
    img = _good_image(tmp_path)
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.8", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2024, 7, 1),
        miner_model="S19k Pro", recovery_image_model="S19k Pro",
        recovery_image_path=img,
        tool_availability=BurnToolAvailability(available=False),
        confirm=True,
    )
    assert orch.plan is not None
    assert orch.plan.sub_rail is OtgSubRail.SD_OTG_CARD_FLASH
    assert not orch.blockers
    assert orch.proof_ladder_state == PROOF_DRY_RUN_READY
    assert orch.ready_to_execute is True


def test_orchestrate_world_mode_blocks_without_tool(tmp_path):
    img = _good_image(tmp_path)
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.9", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2024, 7, 1),
        miner_model="S19k Pro", recovery_image_model="S19k Pro",
        recovery_image_path=img,
        burn_image_parts=(("bootloader", "u-boot.bin"),),
        tool_availability=BurnToolAvailability(available=False),
    )
    assert orch.plan is not None
    assert orch.plan.sub_rail is OtgSubRail.AML_BURN_TOOL_WORLD_MODE
    assert any("no aml_burn_tool" in b for b in orch.blockers)
    assert orch.ready_to_execute is False


def test_orchestrate_confirm_only_dry_run_ready_never_executes(tmp_path):
    img = _good_image(tmp_path)
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.10", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2024, 7, 1),
        miner_model="S19k Pro", recovery_image_model="S19k Pro",
        recovery_image_path=img,
        tool_availability=BurnToolAvailability(available=True),
        confirm=True,
    )
    assert orch.proof_ladder_state == PROOF_DRY_RUN_READY
    assert orch.confirmation_state == "acknowledged_yes"
    # The strongest honest state is dry_run_ready — never "unlocked"/executed,
    # and the wire was never touched.
    assert orch.device_contact == "none"
    assert orch.ready_to_execute is True


def test_orchestration_to_dict_is_serializable_and_names_boundary(tmp_path):
    img = _good_image(tmp_path)
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.11", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2024, 7, 1),
        miner_model="S19k Pro", recovery_image_model="S19k Pro",
        recovery_image_path=img,
        tool_availability=BurnToolAvailability(available=True),
        confirm=True,
    )
    d = orch.to_dict()
    # round-trips through JSON
    json.dumps(d)
    assert d["device_contact"] == "none"
    assert d["live_execution_boundary"] == LIVE_EXECUTION_BOUNDARY
    assert d["plan"]["verdict"] == OtgUnlockVerdict.UNLOCKABLE_OTG.value


# --------------------------------------------------------------------------
# CLI command
# --------------------------------------------------------------------------


def _build_parser():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    cli_mod.register(sub)
    # Mirror register_all(): root global flags (--json/--csv) become
    # subcommand-trailing aliases so `amlogic-unlock <ip> --json` parses.
    from dcent_toolbox.cli.common import add_global_arg_aliases

    for child in sub.choices.values():
        add_global_arg_aliases(child)
    return parser


def test_cli_register_adds_amlogic_unlock():
    parser = _build_parser()
    args = parser.parse_args(["amlogic-unlock", "10.0.0.20", "--dry-run"])
    assert args.func is cli_mod.run
    assert args.dry_run is True


def test_cli_dry_run_is_default_plan_only_json(capsys):
    parser = _build_parser()
    args = parser.parse_args([
        "amlogic-unlock", "10.0.0.21",
        "--board-type", "amlogic", "--fw-date", "2024-07-01",
        "--model", "S19k Pro",
        "--dry-run", "--json",
    ])
    # global flags the run() reads via getattr
    args.output_format = "json"
    args.yes = False
    args.password = None
    cli_mod.run(args)
    out = json.loads(capsys.readouterr().out)
    assert out["results"][0]["ip"] == "10.0.0.21"
    assert out["results"][0]["device_contact"] == "none"
    # dry-run without --yes → no image supplied → confirmation_required blocker
    assert out["results"][0]["proof_ladder_state"] in (
        PROOF_CONFIRMATION_REQUIRED, PROOF_DRY_RUN_READY,
    )


def test_cli_refuses_non_amlogic_via_override_json(capsys):
    parser = _build_parser()
    args = parser.parse_args([
        "amlogic-unlock", "10.0.0.22",
        "--board-type", "zynq", "--fw-date", "2024-07-01", "--json",
    ])
    args.output_format = "json"
    args.yes = False
    args.password = None
    cli_mod.run(args)
    out = json.loads(capsys.readouterr().out)
    res = out["results"][0]
    assert res["proof_ladder_state"] == PROOF_BLOCKED
    assert res["gate"]["refusal_code"] == "not_amlogic"


def test_cli_execute_requires_valid_image_csv(tmp_path, capsys):
    img = _write_image(tmp_path / "ok.img", size=9 * 1024 * 1024, magic=True)
    parser = _build_parser()
    args = parser.parse_args([
        "amlogic-unlock", "10.0.0.23",
        "--board-type", "amlogic", "--fw-date", "2024-07-01",
        "--model", "S19k Pro", "--recovery-model", "S19k Pro",
        "--recovery-image", img, "--csv",
    ])
    args.output_format = "csv"
    args.yes = True   # acknowledge → confirm path
    args.password = None
    cli_mod.run(args)
    text = capsys.readouterr().out
    # header + at least one row
    assert "proof_ladder_state" in text.splitlines()[0]
    assert "10.0.0.23" in text
    # SD/OTG card-flash needs no tool; a valid image + acknowledged → dry_run_ready
    assert PROOF_DRY_RUN_READY in text


def test_cli_relaxed_magic_requires_expected_sha256_csv(tmp_path, capsys):
    img = _write_image(tmp_path / "raw.img", size=9 * 1024 * 1024, magic=False)
    parser = _build_parser()
    args = parser.parse_args([
        "amlogic-unlock", "10.0.0.25",
        "--board-type", "amlogic", "--fw-date", "2024-07-01",
        "--model", "S19k Pro", "--recovery-model", "S19k Pro",
        "--recovery-image", img, "--no-image-magic", "--csv",
    ])
    args.output_format = "csv"
    args.yes = True
    args.password = None
    cli_mod.run(args)
    text = capsys.readouterr().out
    assert "sha256_required" in text
    assert PROOF_CONFIRMATION_REQUIRED in text
    assert PROOF_DRY_RUN_READY not in text


def test_cli_no_targets_empty_json(capsys):
    parser = _build_parser()
    args = parser.parse_args(["amlogic-unlock", "10.0.0.24", "--json"])
    args.output_format = "json"
    args.yes = False
    args.password = None
    args.targets = []  # simulate resolution to nothing
    args.target_list = []
    cli_mod.run(args)
    out = json.loads(capsys.readouterr().out)
    assert out == {"results": []}


def test_cli_fw_date_parser_formats():
    assert cli_mod._parse_fw_date("2024-07-01") == date(2024, 7, 1)
    assert cli_mod._parse_fw_date("20240701") == date(2024, 7, 1)
    assert cli_mod._parse_fw_date("2024/07/01") == date(2024, 7, 1)
    assert cli_mod._parse_fw_date("") is None
    assert cli_mod._parse_fw_date("garbage") is None
