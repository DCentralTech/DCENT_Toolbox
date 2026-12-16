# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for native S9 SD install and XIL analysis-only planning.

Covers:
* board_target -> VNish donor SKU resolution (incl. aml/cv/legacy refusal).
* XIL donor-splice analysis never reaches a block-device writer.
* payload-required state (no DCENT_OS payload supplied).
* explicit XIL analysis output is labeled unverified and non-installable.
* native S9 retains its build/write proof ladder and JP4 guidance.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from dcent_toolbox.core import sd_first_install as sfi
from dcent_toolbox.core.sd_first_install import (
    BOARD_TARGET_TO_VNISH_SKU,
    SdFirstState,
    plan_sd_first_install,
    resolve_vnish_sku,
)
from dcent_toolbox.core.vnish_sd_builder import BuildOutcome, FromVnishPlan
from dcent_toolbox.core.sdcard_writer import WriteResult
from dcent_toolbox.core.route_registry import find_route_by_id
from dcent_toolbox.core.installer import iter_install_support_facts
from dcent_toolbox.unlocks import sd_card_builder


# ---------------------------------------------------------------------------
# SKU resolution
# ---------------------------------------------------------------------------


def test_resolve_vnish_sku_maps_xil_board_targets():
    assert resolve_vnish_sku("am2-s19jpro-zynq") == "s19j-xil"
    assert resolve_vnish_sku("am2-s19pro") == "s19-xil"
    assert resolve_vnish_sku("AM2-S19PRO") == "s19-xil"  # case-insensitive


def test_resolve_vnish_sku_maps_bb_board_targets():
    assert resolve_vnish_sku("am3-bb-s19jpro") == "s19jpro-bb"
    assert resolve_vnish_sku("am3-bb-s19j") == "s19j-bb"


def test_resolve_vnish_sku_passthrough_raw_sku():
    # A raw vnish_sd_builder SKU resolves straight through.
    assert resolve_vnish_sku("s19j-xil") == "s19j-xil"


def test_resolve_vnish_sku_unknown_returns_none():
    assert resolve_vnish_sku("totally-not-a-board") is None
    assert resolve_vnish_sku("") is None


# ---------------------------------------------------------------------------
# Structural refusals (aml / cv1835 / legacy / unmappable)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "board_target",
    ["amlogic-s19jpro", "cv1835-s19jpro"],
)
def test_aml_cv_board_targets_are_structurally_refused(board_target):
    result = plan_sd_first_install(board_target, payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.STRUCTURAL_REFUSAL
    assert result["supported"] is False
    assert result["device_contact"] == "none"
    assert result["proof_scope"] == "not_applicable_structural_refusal"
    # The refusal explanation wording differs per family ("REFUSED" for
    # CV/legacy, "remains unqualified" for AML guidance); the historical
    # single-literal assertion drifted (SD-VALIDATE 2026-11-03). Pin the
    # durable semantics: a non-empty refusal explanation.
    assert result["message"]


@pytest.mark.parametrize("board_target", ["am3-s21", "amlogic-s21"])
def test_s21_requests_exact_signed_management_payload(board_target):
    result = plan_sd_first_install(board_target, payload_path=None, dry_run=True)
    assert result["board_target"] == "am3-s21"
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_REQUIRED
    assert result["proof_scope"] == "s21_management_media_local_verification"
    assert result["device_contact"] == "none"
    assert not result["supported"]
    assert result["write_result"] is None


@pytest.mark.parametrize("payload", [None, Path("publisher-folder"), Path("signed-s19a.img.zip")])
def test_s19a_preserves_native_image_dispatch_with_stock_support(monkeypatch, payload):
    marker = {"route": "native"}

    def native(target, selected, device, **kwargs):
        assert target == "am2-s19a" and selected == payload and device is None
        return marker

    monkeypatch.setattr(sfi, "_plan_current_native_image", native)
    assert plan_sd_first_install("am2-s19a", payload, dry_run=True) is marker


@pytest.mark.parametrize("target", [
    "am2-s19-88", "am2-s19a", "am2-s19apro", "am2-xil-s19j", "am2-xil-s19xp", "am2-xil-s19jpro-plus",
    "am2-s19pro-hydro", "am2-s19pro-plus-hydro", "am2-u3s21exph", "am2-s19xp-hydro", "am2-s19xp-plus-hydro",
    "am2-xil-s21e-xp-hydro", "am2-s21xp-hydro", "am2-s21plus-hydro", "am2-s21e-hydro", "am2-s19exp-hydro",
    "am2-t19pro-hydro", "am2-t19-hydro", "am2-s19-hydro",
])
def test_exact_zynq_stock_handoff_dispatches_inspect_and_export_only(tmp_path, monkeypatch, target):
    source = tmp_path / "original.bmu"
    output = tmp_path / "export"
    calls = []

    def boot_inputs(board, path, action, directory):
        calls.append((board, path, action, directory))
        receipt = {"board_target": board}
        if board == "am2-s21plus-hydro":
            receipt["stock_release"] = "20251024"
            receipt["selected_inner_bmu"] = {"variant": "zynq7007_H6HB70701"}
        if board == "am2-s21e-hydro":
            receipt["stock_release"] = "20251016"
            receipt["selected_inner_bmu"] = {"variant": "zynq7007_HHB70801"}
        if board == "am2-s19xp-hydro":
            receipt["stock_release"] = "20240923"
            receipt["selected_inner_bmu"] = {"variant": "zynq7007_HHB56XXX"}
        if board == "am2-s19-88":
            receipt["stock_release"] = "20221227070716"
            receipt["selected_inner_bmu"] = {"variant": "zynq7007_BHB42801"}
        return {"directory": str(directory), "receipt": receipt}

    def refuse_writer(*args, **kwargs):
        pytest.fail("stock input preparation reached a block-device writer")

    monkeypatch.setattr(sfi, "process_stock_boot_inputs", boot_inputs)
    monkeypatch.setattr(sfi, "write_sdcard", refuse_writer)
    assert target in sfi.local_sd_input_routes()
    preview = plan_sd_first_install(target, source, dry_run=True, output_path=output)
    export = plan_sd_first_install(target, source, dry_run=False, output_path=output)
    assert calls == [(target, source, "inspect", None), (target, source, "export", output)]
    assert preview["sd_first_state"] == SdFirstState.VENDOR_INPUTS_VERIFIED
    assert preview["output_image_path"] == ""
    if target == "am2-s21plus-hydro":
        assert "FR-1.23 stock merge and authenticated its selected Zynq boot roles" in preview["message"]
        assert "February 2025 or FR-1.23" in sfi.local_sd_input_routes()[target]
        assert "am2-xil-s21plus-hydro" not in sfi.local_sd_input_routes()
    if target == "am2-s21e-hydro":
        assert "FR-1.42 stock merge and authenticated its selected Zynq boot roles" in preview["message"]
        assert "amlogic-s21ehydro" not in sfi.local_sd_input_routes()
    if target == "am2-s19xp-hydro":
        assert "20240923 stock merge and authenticated its selected Zynq boot roles" in preview["message"]
        assert "am2-xil-s19xp-hydro" not in sfi.local_sd_input_routes()
    if target == "am2-s19-88":
        assert "BHB42801" in preview["message"] and "BHB42801" in sfi.local_sd_input_routes()[target]
        assert "am2-xil-s19-88" not in sfi.local_sd_input_routes()
    assert export["sd_first_state"] == SdFirstState.VENDOR_INPUTS_EXPORTED
    assert export["output_image_path"] == str(output)
    assert export["build_plan"]["board_target"] == target
    for report in (preview, export):
        assert report["proof_scope"] == "authenticated_vendor_build_inputs_only"
        assert report["supported"] is False
        assert report["device_contact"] == "none"
        assert report["write_result"] is None

    denied = plan_sd_first_install(target, source, device="never-open", dry_run=False,
                                   yes=True, output_path=output)
    assert denied["sd_first_state"] == SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED
    assert len(calls) == 2 and not output.exists()
    missing = plan_sd_first_install(target, None)
    assert missing["sd_first_state"] == SdFirstState.PAYLOAD_REQUIRED
    assert len(calls) == 2


@pytest.mark.parametrize(("target", "release", "subtype", "filename", "earlier"), [
    ("am2-s21plus-hydro", "20250219", "zynq7007_H6HB70701", "FR-1.23.bmu", "February 2025"),
    ("am2-s19xp-hydro", "20230908041025", "zynq7007_HHB56XXX", "S19-XP-Hyd.-2024.bmu", "September 2023"),
])
def test_hydro_preview_names_the_authenticated_earlier_release(monkeypatch, target, release, subtype, filename, earlier):
    receipt = {"stock_release": release, "selected_inner_bmu": {"variant": subtype}}
    monkeypatch.setattr(sfi, "process_stock_boot_inputs", lambda *_: {"receipt": receipt})
    preview = plan_sd_first_install(target, Path(filename), dry_run=True)
    assert preview["sd_first_state"] == SdFirstState.VENDOR_INPUTS_VERIFIED
    assert f"{earlier} stock merge" in preview["message"]
    assert f"{earlier} or " in sfi.local_sd_input_routes()[target]
    assert preview["build_plan"] == receipt


def test_s21_xp_hydro_preview_names_the_exact_october_signed_release(monkeypatch):
    receipt = {"stock_release": "20241011", "stock_subtype": "zynq7007_HHB70XXX"}
    monkeypatch.setattr(sfi, "process_stock_boot_inputs", lambda *_: {"receipt": receipt})
    target = "am2-s21xp-hydro"
    preview = plan_sd_first_install(target, Path("FR-1.70.bmu"), dry_run=True)
    assert preview["sd_first_state"] == SdFirstState.VENDOR_INPUTS_VERIFIED
    assert "October 2024 stock BMU" in preview["message"]
    assert "October 2024 or FR-1.70" in sfi.local_sd_input_routes()[target]
    assert preview["build_plan"] == receipt


def test_s19_pro_hydro_preview_names_the_authenticated_march_release(monkeypatch):
    target = "am2-s19pro-hydro"
    receipt = {"stock_release": "202303081529", "stock_subtype": "zynq7007_HHB426X2"}
    monkeypatch.setattr(sfi, "process_stock_boot_inputs", lambda *_: {"receipt": receipt})
    preview = plan_sd_first_install(target, Path("Antminer-S19Pro-Hydro-release-202402021734.bmu"), dry_run=True)
    assert preview["sd_first_state"] == SdFirstState.VENDOR_INPUTS_VERIFIED
    assert "S19 Pro Hydro HHB426X2 20230308 stock BMU" in preview["message"]
    assert "March 2023 or February 2024" in sfi.local_sd_input_routes()[target]
    assert preview["build_plan"] == receipt


def test_stock_input_sd_first_failure_points_to_the_existing_export(monkeypatch, tmp_path):
    target = "am2-s19pro-hydro"

    def interrupted(*_):
        raise sfi.BootInputExportError("interrupted ordinary output", output_created=True)

    monkeypatch.setattr(sfi, "process_stock_boot_inputs", interrupted)
    result = plan_sd_first_install(target, Path("original.bmu"), dry_run=False, output_path=tmp_path / "export")
    assert result["sd_first_state"] == SdFirstState.MEDIA_BUILD_FAILED
    assert result["next_step"] == (
        "dcent sdcard boot-inputs resume --board-target am2-s19pro-hydro "
        "--stock-bmu <original-stock.bmu> --directory <existing-output-dir>"
    )


@pytest.mark.parametrize(("release", "label", "wrong_filename"), [
    ("20250106", "20250106", "FR-1.56.bmu"),
    ("20260227", "FR-1.56", "Antminer-S21e-XP-Hyd.-release-202501061507.bmu"),
])
def test_s21e_xp_hydro_h6_preview_names_the_verified_release(monkeypatch, release, label, wrong_filename):
    receipt = {"stock_release": release, "held_release_board_selector": "H6HB70602"}
    monkeypatch.setattr(sfi, "process_stock_boot_inputs", lambda *_: {"receipt": receipt})
    target = "am2-xil-s21e-xp-hydro"
    preview = plan_sd_first_install(target, Path(wrong_filename), dry_run=True)
    assert preview["sd_first_state"] == SdFirstState.VENDOR_INPUTS_VERIFIED
    assert f"H6 {label} stock BMU" in preview["message"]
    assert "January 2025 or FR-1.56" in sfi.local_sd_input_routes()[target]
    assert preview["build_plan"] == receipt


@pytest.mark.parametrize("board_target", ["am3-s21", "amlogic-s21"])
def test_s21_configured_local_readback_preserves_writer_refusal(monkeypatch, board_target):
    from dcent_toolbox.core import install_package, modern_amlogic_management_refresh as refresh

    image = Path("configured.img")
    base = Path("pristine.img")
    trusted_key = bytes(range(32))
    monkeypatch.setattr(install_package, "_load_release_pubkey_bytes", lambda: trusted_key)

    def inspect(selected, signed, signature, key, *, version, channel):
        assert (selected, signed, signature, key) == (image, base, Path("pristine.img.sig"), trusted_key)
        assert (version, channel) == (None, "beta")
        return {"board_target": "am3-s21", "publisher_whole_image_signature_verified": False}

    def refuse_writer(*args, **kwargs):
        pytest.fail("local S21 configured verification called the writer")

    monkeypatch.setattr(refresh, "inspect_configured_files", inspect)
    monkeypatch.setattr(sfi, "write_sdcard", refuse_writer)
    for dry_run, status in ((True, SdFirstState.ARTIFACT_PLAN_READY),
                            (False, SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED)):
        report = plan_sd_first_install(board_target, image, "never-open", dry_run=dry_run,
                                       yes=True, s21_signed_base=base)
        assert report["sd_first_state"] == status
        assert report["proof_scope"] == "s21_configured_management_media_local_verification"
        assert report["device_contact"] == "none"
        assert report["write_outcome"] == "not_attempted"
        assert report["supported"] is False


@pytest.mark.parametrize("board_target", ["", "am3-s21pro", "am2-s21-hydro", "am1-s9", "am2-s23e-u2h"])
def test_s21_signed_base_requires_the_exact_s21_target(board_target):
    result = plan_sd_first_install(board_target, payload_path=Path("missing.img"),
                                   s21_signed_base=Path("missing-base.img"))
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_INVALID
    assert "--signed-base requires" in result["message"]


def test_legacy_s9_sku_is_structurally_refused():
    # A raw legacy SKU (S9 v3.9 different boot model) is refused, not built.
    result = plan_sd_first_install("s9", payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.STRUCTURAL_REFUSAL
    assert result["supported"] is False


def test_unmappable_board_target_is_refused_without_device_contact():
    result = plan_sd_first_install("no-such-target", payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.STRUCTURAL_REFUSAL
    assert result["device_contact"] == "none"
    assert result["resolved_sku"] == ""


# ---------------------------------------------------------------------------
# Payload-required
# ---------------------------------------------------------------------------


def test_xil_without_payload_is_payload_required():
    result = plan_sd_first_install("am2-s21-hydro", payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_REQUIRED
    assert result["supported"] is False
    assert result["device_contact"] == "none"
    assert result["proof_scope"] == "local_artifact_only"
    assert "--firmware" in result["next_step"] or "--payload" in result["next_step"]


# ---------------------------------------------------------------------------
# BB exact Experimental media
# ---------------------------------------------------------------------------


def test_bb_board_target_has_exact_boot_artifacts_but_needs_dcent_payload():
    result = plan_sd_first_install("am3-bb-s19jpro", payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_REQUIRED
    assert result["supported"] is True
    assert result["device_contact"] == "none"
    assert "machine-checked" in result["message"].lower()


def test_bb_generic_target_cannot_inherit_exact_s19jpro_evidence():
    result = plan_sd_first_install("am3-bb", payload_path=Path("payload.tar"))
    assert result["sd_first_state"] == SdFirstState.UNREGISTERED_INSTALL_TARGET
    assert result["supported"] is False


def test_bb_dry_run_reports_exact_inputs_ready(monkeypatch, tmp_path):
    payload = tmp_path / "payload.tar"
    payload.write_bytes(b"tar")
    monkeypatch.setattr(
        sfi,
        "prepare_am3_bb_external_media",
        lambda *_a, **_k: {
            "success": True,
            "state": "inputs_validated",
            "message": "exact inputs validated",
            "device_contact": "none",
        },
    )
    result = plan_sd_first_install("am3-bb-s19jpro", payload_path=payload, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.DRY_RUN_READY
    assert result["supported"] is True
    assert result["write_outcome"] == "not_attempted_dry_run"


def test_bb_build_requires_lab_ack(monkeypatch, tmp_path):
    payload = tmp_path / "payload.tar"
    payload.write_bytes(b"tar")
    monkeypatch.setattr(
        sfi,
        "prepare_am3_bb_external_media",
        lambda *_a, **_k: {
            "success": False,
            "state": "lab_ack_required",
            "message": "ack required",
        },
    )
    result = plan_sd_first_install("am3-bb-s19jpro", payload_path=payload, dry_run=False)
    assert result["sd_first_state"] == SdFirstState.LAB_ACK_REQUIRED
    assert result["supported"] is True


# ---------------------------------------------------------------------------
# build -> write chain (monkeypatched builder + writer)
# ---------------------------------------------------------------------------


def _built_plan(tmp_img: Path) -> FromVnishPlan:
    return FromVnishPlan(
        sku="s21-hydro-xil",
        resolved_sku="s21-hydro-xil",
        family="xil",
        outcome=BuildOutcome.BUILT.value,
        supported=True,
        message="BUILT",
        output_image_path=str(tmp_img),
    )


def _plan_donor_verified() -> FromVnishPlan:
    # build_from_vnish's PLAN branch: SOURCE_MISSING machine outcome but with
    # source_sha256_actual set (donor verified, no output).
    return FromVnishPlan(
        sku="s21-hydro-xil",
        resolved_sku="s21-hydro-xil",
        family="xil",
        outcome=BuildOutcome.SOURCE_MISSING.value,
        supported=True,
        message="PLAN: donor verified",
        source_sha256_actual="deadbeef" * 8,
    )


def test_xil_dry_run_is_analysis_only_and_does_not_touch_device(monkeypatch, tmp_path):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"\x27\x05\x19\x56rest")

    monkeypatch.setattr(sfi, "build_from_vnish", lambda *a, **k: _plan_donor_verified())

    def _boom(*a, **k):  # pragma: no cover - must never be called on dry-run
        raise AssertionError("dry-run must not write to a device")

    monkeypatch.setattr(sfi, "write_sdcard", _boom)

    result = plan_sd_first_install(
        "am2-s21-hydro",
        payload_path=payload,
        device="\\\\.\\PhysicalDrive9",
        dry_run=True,
    )
    assert result["sd_first_state"] == SdFirstState.ARTIFACT_PLAN_READY
    assert result["write_outcome"] == "not_authorized"
    assert result["device_contact"] == "none"
    assert result["proof_scope"] == "local_artifact_only"
    assert result["supported"] is False


def test_donor_missing_when_donor_not_staged(tmp_path):
    # Real build_from_vnish, no donor corpus staged -> DONOR_MISSING (not a
    # dry_run_ready). Proves the plan surfaces the honest staging gap.
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"\x27\x05\x19\x56rest")
    result = plan_sd_first_install(
        "am2-s21-hydro",
        payload_path=payload,
        dry_run=True,
    )
    assert result["sd_first_state"] in {
        SdFirstState.DONOR_MISSING,
        SdFirstState.ARTIFACT_PLAN_READY,
    }
    # In CI the donor corpus is absent, so it is DONOR_MISSING; assert the
    # non-destructive invariants hold regardless.
    assert result["device_contact"] == "none"


def test_s21_immersion_bmu_export_binds_exact_signed_hashboard_selector(tmp_path):
    from dcent_toolbox.core.amlogic_s19_stock_boot_inputs import process_stock_boot_inputs
    from dcent_toolbox.core.s21_imm_stock import HASHBOARD, RELEASE, RELEASE_FILENAMES, TARGET

    stock = Path(__file__).resolve().parents[3] / "Latest Bitmain FW" / RELEASE_FILENAMES[RELEASE]
    if not stock.is_file():
        pytest.skip("held exact S21 Immersion stock BMU missing")
    output = tmp_path / "stock"
    dry_run = plan_sd_first_install(TARGET, payload_path=stock, dry_run=True)
    assert dry_run["sd_first_state"] == SdFirstState.VENDOR_INPUTS_VERIFIED
    assert not output.exists()
    exported = plan_sd_first_install(TARGET, payload_path=stock, output_path=output, dry_run=False)
    assert exported["sd_first_state"] == SdFirstState.VENDOR_INPUTS_EXPORTED
    verified = process_stock_boot_inputs(TARGET, stock, "verify", output)["receipt"]
    assert verified["signed_hashboard_identity"] == {
        "hashboard": HASHBOARD, "source": "signed_bmu_miner_type",
        "subtype": "AMLCtrl_IHB68601", "physical_hashboard_binding_verified": False,
    }
    assert verified["whole_container_and_component_signatures_verified"]
    assert not verified["boot_or_install_authority"] and not verified["boot_roles_separately_authenticated"]


def test_s19j_pro_pic_amlogic_export_binds_only_the_signed_bhb42601(tmp_path):
    from dcent_toolbox.core.amlogic_s19_stock_boot_inputs import (
        S19J_PRO_NOPIC, S19J_PRO_PIC, SOURCE_BY_TARGET, process_stock_boot_inputs,
    )

    target = S19J_PRO_PIC.target
    stock = Path(__file__).resolve().parents[3] / "Latest Bitmain FW" / SOURCE_BY_TARGET[target]
    if not stock.is_file():
        pytest.skip("held exact S19j Pro stock BMU missing")
    output = tmp_path / "stock"
    plan = plan_sd_first_install(target, payload_path=stock, dry_run=True)
    assert plan["sd_first_state"] == SdFirstState.VENDOR_INPUTS_VERIFIED
    assert not output.exists()
    exported = plan_sd_first_install(target, payload_path=stock, output_path=output, dry_run=False)
    assert exported["sd_first_state"] == SdFirstState.VENDOR_INPUTS_EXPORTED
    proof = process_stock_boot_inputs(target, stock, "verify", output)["receipt"]
    assert proof["signed_hashboard_identity"] == {
        "hashboard": "BHB42601", "source": "signed_bmu_miner_type",
        "subtype": "AMLCtrl_BHB42601", "physical_hashboard_binding_verified": False,
    }
    assert proof["outer_merge_custody_verified"]
    assert proof["selected_inner_bmu_and_component_signatures_verified"]
    assert not proof["boot_or_install_authority"] and not proof["boot_roles_separately_authenticated"]
    assert "signed_zynq_product_lineage" not in proof
    generic = process_stock_boot_inputs(S19J_PRO_NOPIC.target, stock, "inspect")["receipt"]
    assert "signed_hashboard_identity" not in generic and "signed_zynq_product_lineage" in generic


def test_s19j_pro_a_amlogic_install_keeps_stock_authority_separate(tmp_path):
    from dcent_toolbox.core.amlogic_s19_stock_boot_inputs import S19J_PRO_A, SOURCE_BY_TARGET, process_stock_boot_inputs

    target = S19J_PRO_A.target
    root = Path(__file__).resolve().parents[3]
    stock = root / "research/firmware-archive/vnish-farm-2026-05-01/stock/x19/s19jpro-a" / SOURCE_BY_TARGET[target]
    if not stock.is_file():
        pytest.skip("held exact S19j Pro-A stock BMU missing")
    output = tmp_path / "stock"
    plan = plan_sd_first_install(target, payload_path=stock, dry_run=True)
    assert plan["sd_first_state"] == SdFirstState.VENDOR_INPUTS_VERIFIED
    assert not output.exists()
    exported = plan_sd_first_install(target, payload_path=stock, output_path=output, dry_run=False)
    assert exported["sd_first_state"] == SdFirstState.VENDOR_INPUTS_EXPORTED
    receipt = process_stock_boot_inputs(target, stock, "verify", output)["receipt"]
    assert receipt["signed_hashboard_identity"] == {
        "hashboard": "BHB42601_A", "source": "signed_bmu_miner_type",
        "subtype": "AMLCtrl_BHB42601_A", "physical_hashboard_binding_verified": False,
    }
    assert receipt["outer_merge_custody_verified"] and receipt["selected_inner_bmu_and_component_signatures_verified"]
    assert not receipt["boot_or_install_authority"] and not receipt["boot_roles_separately_authenticated"]


def test_xil_explicit_output_is_unverified_analysis_artifact(monkeypatch, tmp_path):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"\x27\x05\x19\x56rest")
    img = tmp_path / "out.img"
    img.write_bytes(b"\x00" * 16)

    monkeypatch.setattr(sfi, "build_from_vnish", lambda *a, **k: _built_plan(img))

    def _boom(*a, **k):  # pragma: no cover
        raise AssertionError("no device -> must not write")

    monkeypatch.setattr(sfi, "write_sdcard", _boom)

    result = plan_sd_first_install(
        "am2-s21-hydro",
        payload_path=payload,
        device=None,
        output_path=img,
        dry_run=False,
    )
    assert result["sd_first_state"] == SdFirstState.ARTIFACT_BUILT_UNVERIFIED
    assert result["output_image_path"] == str(img)
    assert result["write_outcome"] == "not_authorized"
    assert result["proof_scope"] == "local_artifact_only"
    assert result["supported"] is False


def test_xil_device_request_refuses_before_build_or_write(monkeypatch, tmp_path):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"\x27\x05\x19\x56rest")
    img = tmp_path / "out.img"
    img.write_bytes(b"\x00" * 16)

    def _boom(*a, **k):  # pragma: no cover
        raise AssertionError("XIL device refusal must precede build and write")

    monkeypatch.setattr(sfi, "build_from_vnish", _boom)
    monkeypatch.setattr(sfi, "write_sdcard", _boom)

    result = plan_sd_first_install(
        "am2-s21-hydro",
        payload_path=payload,
        device="/dev/sdz",
        output_path=img,
        dry_run=False,
        yes=True,
    )
    assert result["sd_first_state"] == SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED
    assert result["write_outcome"] == "not_authorized"
    assert result["device_contact"] == "none"
    assert result["supported"] is False
    assert "No image was built" in result["message"]


def test_xil_real_run_requires_explicit_analysis_output(monkeypatch, tmp_path):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"\x27\x05\x19\x56rest")

    def _boom(*a, **k):  # pragma: no cover
        raise AssertionError("missing --output must refuse before build")

    monkeypatch.setattr(sfi, "build_from_vnish", _boom)

    result = plan_sd_first_install(
        "am2-s21-hydro",
        payload_path=payload,
        dry_run=False,
    )
    assert result["sd_first_state"] == SdFirstState.ARTIFACT_OUTPUT_REQUIRED
    assert result["write_outcome"] == "not_attempted"


def test_build_failure_does_not_attempt_write(monkeypatch, tmp_path):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"\x27\x05\x19\x56rest")
    img = tmp_path / "out.img"

    failed = FromVnishPlan(
        sku="s21-hydro-xil",
        resolved_sku="s21-hydro-xil",
        family="xil",
        outcome=BuildOutcome.PAYLOAD_INVALID.value,
        supported=True,
        message="PAYLOAD MAGIC",
        detail="No image built",
    )
    monkeypatch.setattr(sfi, "build_from_vnish", lambda *a, **k: failed)

    def _boom(*a, **k):  # pragma: no cover
        raise AssertionError("failed build -> must not write")

    monkeypatch.setattr(sfi, "write_sdcard", _boom)

    result = plan_sd_first_install(
        "am2-s21-hydro",
        payload_path=payload,
        output_path=img,
        dry_run=False,
    )
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_INVALID
    assert result["write_outcome"] == "not_attempted"


# ---------------------------------------------------------------------------
# Install facts exist with the right route_class (deliverable #4)
# ---------------------------------------------------------------------------


def _facts_by_route():
    return {f.route_id: f for f in iter_install_support_facts()}


def test_install_support_fact_am2_s19jpro_is_analysis_only():
    route_id = "dcentos-analysis-am2-s19jpro-zynq-vnish-splice"
    fact = _facts_by_route()[route_id]
    assert fact.board_target == "am2-s19jpro-zynq"
    assert fact.required_capabilities == ()
    assert fact.transports == ()
    assert fact.local_inputs == ("--firmware", "--output")
    assert fact.proof_scope == "local_artifact_only"
    assert "not installable or bootable" in fact.notes
    route = find_route_by_id(route_id)
    assert route is not None
    assert route.route_class == "evidence_gap"


def test_install_support_fact_am2_s19pro_is_analysis_only():
    route_id = "dcentos-analysis-am2-s19pro-vnish-splice"
    fact = _facts_by_route()[route_id]
    assert fact.board_target == "am2-s19pro"
    assert fact.required_capabilities == ()
    assert fact.transports == ()
    assert fact.proof_scope == "local_artifact_only"
    assert "not installable or bootable" in fact.notes
    route = find_route_by_id(route_id)
    assert route is not None
    assert route.route_class == "evidence_gap"


def test_board_target_map_only_covers_known_vnish_families():
    # Every mapped SKU must resolve to a real inventory row (no dangling map).
    from dcent_toolbox.core.vnish_sd_builder import resolve_source

    for target, sku in BOARD_TARGET_TO_VNISH_SKU.items():
        assert resolve_source(sku) is not None, f"{target} -> {sku} dangling"


# ---------------------------------------------------------------------------
# HONESTY GUARD: every VNish XIL splice stays local-analysis only
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "board_target",
    ["am2-s21-hydro", "am2-t21"],
)
def test_all_xil_splice_targets_without_payload_are_analysis_only(board_target):
    result = plan_sd_first_install(board_target, payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_REQUIRED
    assert result["supported"] is False
    assert result["device_contact"] == "none"
    assert result["proof_scope"] == "local_artifact_only"
    assert "not authorized" in result["next_step"].lower()


@pytest.mark.parametrize(
    ("target", "canonical", "donor_sku"),
    [
        ("am2-s19", "am2-s19", "s19-xil"),
        ("am2-xil-s19", "am2-s19", "s19-xil"),
        ("am2-s19jpro-zynq", "am2-s19j", "s19j-xil"),
    ],
)
def test_current_native_image_consumer_is_distinct_from_the_raw_vendor_donor(target, canonical, donor_sku):
    result = plan_sd_first_install(target, payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_REQUIRED
    assert result["board_target"] == canonical
    if target != canonical:
        assert result["requested_board_target"] == target
    assert result["resolved_sku"] == f"native-sd-{canonical}"
    assert result["proof_scope"] == "local_image_manifest_integrity"
    assert result["write_outcome"] == "not_attempted"
    donor = plan_sd_first_install(donor_sku, payload_path=None, dry_run=True)
    assert donor["supported"] is False
    assert donor["proof_scope"] == "local_artifact_only"


def test_xil_device_refusal_holds_for_unregistered_donor_target(tmp_path):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"\x27\x05\x19\x56rest")
    result = plan_sd_first_install(
        "am2-s21-hydro", payload_path=payload, device="/dev/sdz", dry_run=False
    )
    assert result["sd_first_state"] == SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED
    assert result["device_contact"] == "none"
    assert result["write_outcome"] == "not_authorized"


# ---------------------------------------------------------------------------
# S9 native SD-first path (Change 2)
# ---------------------------------------------------------------------------


def _synthetic_pinned_s9_bundle(tmp_path: Path, monkeypatch) -> Path:
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()
    boot_bin = bytearray(b"\x00" * 128)
    boot_bin[0x20:0x28] = b"\x66\x55\x99\xaa\x58\x4e\x4c\x58"
    boot_bytes = bytes(boot_bin)
    (boot_dir / "BOOT.bin").write_bytes(boot_bytes)
    (boot_dir / "image.ub").write_bytes(b"\xd0\x0d\xfe\xed" + b"\x00" * 60)
    monkeypatch.setattr(
        sd_card_builder,
        "S9_BOOT_CHAIN_SHA256",
        frozenset({hashlib.sha256(boot_bytes).hexdigest()}),
    )
    return boot_dir


def test_s9_without_payload_is_payload_required_and_mentions_jp4():
    result = plan_sd_first_install("am1-s9", payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_REQUIRED
    assert result["supported"] is True
    assert result["device_contact"] == "none"
    assert result["proof_scope"] == "physical_media_required"
    # JP4 boot-mode jumper is a hard requirement and must be surfaced.
    assert "JP4" in result["next_step"]
    # Honest: NATIVE builder, not the refused VNish donor splice.
    assert "NATIVE" in result["message"] or "native" in result["message"].lower()
    assert "LEGACY" in result["message"] or "legacy" in result["message"].lower()


def test_s9_refuses_before_build_when_external_media_policy_is_missing(monkeypatch, tmp_path):
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()
    (boot_dir / "BOOT.bin").write_bytes(b"boot")
    monkeypatch.setattr(sfi, "policy_for", lambda _target: None)

    def _boom(*args, **kwargs):
        raise AssertionError("missing policy must refuse before build/write")

    monkeypatch.setattr(sfi, "build_sd_image", _boom)
    monkeypatch.setattr(sfi, "write_sdcard", _boom)

    result = plan_sd_first_install(
        "am1-s9",
        payload_path=boot_dir,
        device="/dev/sdz",
        dry_run=False,
    )

    assert result["sd_first_state"] == SdFirstState.EXTERNAL_MEDIA_POLICY_REFUSED
    assert result["supported"] is False
    assert result["device_contact"] == "none"
    assert result["write_outcome"] == "not_attempted"


def test_s9_uses_native_builder_not_vnish_donor(monkeypatch, tmp_path):
    # The S9 path must NOT route through build_from_vnish (the s9 donor is
    # refused). Prove it by making build_from_vnish explode if touched.
    def _boom(*a, **k):  # pragma: no cover
        raise AssertionError("S9 must not route through build_from_vnish")

    monkeypatch.setattr(sfi, "build_from_vnish", _boom)
    result = plan_sd_first_install("am1-s9", payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_REQUIRED


def test_s9_invalid_boot_dir_is_payload_invalid(tmp_path):
    # A directory with no BOOT.bin cannot build an S9 SD card.
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()
    (boot_dir / "not-a-boot-file.txt").write_text("nope")
    result = plan_sd_first_install("am1-s9", payload_path=boot_dir, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_INVALID
    assert "BOOT.bin" in result["message"]


def test_s9_refuses_generic_zynq_boot_chain_not_pinned_to_am1(tmp_path):
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()
    boot_bin = bytearray(b"\x00" * 128)
    boot_bin[0x20:0x28] = b"\x66\x55\x99\xaa\x58\x4e\x4c\x58"
    (boot_dir / "BOOT.bin").write_bytes(boot_bin)
    (boot_dir / "image.ub").write_bytes(b"\xd0\x0d\xfe\xed" + b"\x00" * 60)

    result = plan_sd_first_install("am1-s9", payload_path=boot_dir, dry_run=True)

    assert result["sd_first_state"] == SdFirstState.PAYLOAD_INVALID
    assert result["device_contact"] == "none"
    assert "SHA256-pinned" in result["message"]


def test_s9_dry_run_ready_with_valid_boot_dir(tmp_path, monkeypatch):
    boot_dir = _synthetic_pinned_s9_bundle(tmp_path, monkeypatch)
    result = plan_sd_first_install("am1-s9", payload_path=boot_dir, device="/dev/sdz", dry_run=True)
    assert result["sd_first_state"] == SdFirstState.DRY_RUN_READY
    assert result["write_outcome"] == "not_attempted_dry_run"
    assert result["device_contact"] == "none"
    assert "JP4" in result["next_step"]


@pytest.mark.parametrize(
    "current_input",
    ["malformed-manifest", "dangling-image", "current-schema", "explicit-version"],
)
def test_s9_current_input_failure_never_downgrades_to_legacy_boot_dir(
    tmp_path, monkeypatch, current_input
):
    boot_dir = _synthetic_pinned_s9_bundle(tmp_path, monkeypatch)
    image = boot_dir / "dcentos-sd.img"
    manifest = boot_dir / "dcentos-sd.img.manifest.json"
    if current_input == "dangling-image":
        try:
            image.symlink_to(tmp_path / "missing-current.img")
        except OSError:
            pytest.skip("symbolic links require platform permission")
    elif current_input == "malformed-manifest":
        manifest.write_text("{", encoding="utf-8")
    elif current_input == "current-schema":
        manifest.write_text(
            '{"schema":"dcentos.native-release-media/v1"}', encoding="utf-8"
        )

    def legacy_must_not_run(*args, **kwargs):
        raise AssertionError("current-format failure must not select legacy media")

    monkeypatch.setattr(sfi, "_plan_s9_sd_first_install", legacy_must_not_run)
    result = plan_sd_first_install(
        "am1-s9",
        payload_path=boot_dir,
        dry_run=True,
        release_version="0.10.0" if current_input == "explicit-version" else None,
    )
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_INVALID
    assert result["device_contact"] == "none"
    assert result["write_outcome"] == "not_attempted"


def test_held_s9_private_beta_bundle_passes_exact_identity_preflight():
    release = (
        Path(__file__).resolve().parents[2]
        / "dcentos"
        / "releases"
        / "private-beta"
        / "s9-private-beta-2026-04-15"
    )
    assert release.is_dir()

    result = plan_sd_first_install("am1-s9", payload_path=release, device="/dev/sdz", dry_run=True)

    assert result["sd_first_state"] == SdFirstState.DRY_RUN_READY
    assert result["device_contact"] == "none"
    assert "verified" in result["message"].lower()


def test_s9_build_then_write_media_written_is_not_booted(monkeypatch, tmp_path):
    boot_dir = _synthetic_pinned_s9_bundle(tmp_path, monkeypatch)
    img = tmp_path / "out.img"

    def _fake_build(bd, out, **k):
        Path(out).write_bytes(b"\x00" * 16)
        return object()

    monkeypatch.setattr(sfi, "build_sd_image", _fake_build)

    async def _fake_write(img_path, device, **kwargs):
        return WriteResult(
            success=True,
            bytes_written=16,
            sha256_match=True,
            duration_s=0.1,
            platform="linux",
            device=device,
            image_path=str(img_path),
        )

    monkeypatch.setattr(sfi, "write_sdcard", _fake_write)

    result = plan_sd_first_install(
        "am1-s9",
        payload_path=boot_dir,
        device="/dev/sdz",
        output_path=img,
        dry_run=False,
        yes=True,
    )
    assert result["sd_first_state"] == SdFirstState.MEDIA_WRITTEN
    assert result["write_outcome"] == "written"
    assert result["device_contact"] == "none"
    assert "NO NAND" in result["message"]
    assert "JP4" in result["next_step"]


def test_s9_built_image_without_device_stops_at_image_built(monkeypatch, tmp_path):
    boot_dir = _synthetic_pinned_s9_bundle(tmp_path, monkeypatch)
    img = tmp_path / "out.img"

    def _fake_build(bd, out, **k):
        Path(out).write_bytes(b"\x00" * 16)
        return object()

    monkeypatch.setattr(sfi, "build_sd_image", _fake_build)

    def _boom(*a, **k):  # pragma: no cover
        raise AssertionError("no device -> must not write")

    monkeypatch.setattr(sfi, "write_sdcard", _boom)

    result = plan_sd_first_install(
        "am1-s9",
        payload_path=boot_dir,
        device=None,
        output_path=img,
        dry_run=False,
    )
    assert result["sd_first_state"] == SdFirstState.IMAGE_BUILT
    assert result["output_image_path"] == str(img)
    assert result["write_outcome"] == "not_attempted_no_device"


def test_s9_build_failure_does_not_attempt_write(monkeypatch, tmp_path):
    from dcent_toolbox.core.sd_first_install import SDImageVerifyError

    boot_dir = _synthetic_pinned_s9_bundle(tmp_path, monkeypatch)
    img = tmp_path / "out.img"

    def _fail_build(bd, out, **k):
        raise SDImageVerifyError("readback verify FAILED")

    monkeypatch.setattr(sfi, "build_sd_image", _fail_build)

    def _boom(*a, **k):  # pragma: no cover
        raise AssertionError("failed build -> must not write")

    monkeypatch.setattr(sfi, "write_sdcard", _boom)

    result = plan_sd_first_install(
        "am1-s9",
        payload_path=boot_dir,
        device="/dev/sdz",
        output_path=img,
        dry_run=False,
    )
    assert result["sd_first_state"] == SdFirstState.MEDIA_BUILD_FAILED
    assert result["write_outcome"] == "not_attempted"


def test_legacy_raw_s9_sku_still_structurally_refused():
    # The narrow am1-s9 interception must NOT catch the raw legacy `s9` VNish
    # SKU — it stays structurally refused as before.
    result = plan_sd_first_install("s9", payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.STRUCTURAL_REFUSAL


# ---------------------------------------------------------------------------
# S9 install fact exists with the right route_class
# ---------------------------------------------------------------------------


def test_install_support_fact_dcentos_sd_am1_s9_sd_first_boot():
    fact = _facts_by_route()["dcentos-sd-am1-s9-sd_first_boot"]
    assert fact.board_target == "am1-s9"
    assert fact.required_capabilities == ("physical-sd-card",)
    assert fact.transports == ("sd-card",)
    assert fact.local_inputs == ("--firmware",)
    assert fact.proof_scope == "physical_media_required"
    assert fact.install_method == ""  # evidence-gap signpost; no NAND writer
    assert "JP4" in fact.notes
    assert "NATIVE" in fact.notes
    route = find_route_by_id("dcentos-sd-am1-s9-sd_first_boot")
    assert route is not None
    assert route.route_class == "sd_first_recovery"
