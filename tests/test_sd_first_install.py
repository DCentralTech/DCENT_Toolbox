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
from dcent_toolbox.exploits import sd_card_builder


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
    ["amlogic-s21", "amlogic-s19jpro", "am3-s21", "cv1835-s19jpro"],
)
def test_aml_cv_board_targets_are_structurally_refused(board_target):
    result = plan_sd_first_install(board_target, payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.STRUCTURAL_REFUSAL
    assert result["supported"] is False
    assert result["device_contact"] == "none"
    assert "REFUSED" in result["message"]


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
    result = plan_sd_first_install("am2-s19jpro-zynq", payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_REQUIRED
    assert result["supported"] is False
    assert result["device_contact"] == "none"
    assert result["proof_scope"] == "local_artifact_only"
    assert "--firmware" in result["next_step"] or "--payload" in result["next_step"]


# ---------------------------------------------------------------------------
# BB exact Experimental media
# ---------------------------------------------------------------------------


def test_bb_board_target_has_exact_boot_artifacts_but_needs_dcent_payload():
    result = plan_sd_first_install(
        "am3-bb-s19jpro", payload_path=None, dry_run=True
    )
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
    result = plan_sd_first_install(
        "am3-bb-s19jpro", payload_path=payload, dry_run=True
    )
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
    result = plan_sd_first_install(
        "am3-bb-s19jpro", payload_path=payload, dry_run=False
    )
    assert result["sd_first_state"] == SdFirstState.LAB_ACK_REQUIRED
    assert result["supported"] is True


# ---------------------------------------------------------------------------
# build -> write chain (monkeypatched builder + writer)
# ---------------------------------------------------------------------------


def _built_plan(tmp_img: Path) -> FromVnishPlan:
    return FromVnishPlan(
        sku="s19j-xil",
        resolved_sku="s19j-xil",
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
        sku="s19j-xil",
        resolved_sku="s19j-xil",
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
        "am2-s19jpro-zynq", payload_path=payload,
        device="\\\\.\\PhysicalDrive9", dry_run=True,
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
        "am2-s19jpro-zynq", payload_path=payload, dry_run=True,
    )
    assert result["sd_first_state"] in {
        SdFirstState.DONOR_MISSING, SdFirstState.ARTIFACT_PLAN_READY,
    }
    # In CI the donor corpus is absent, so it is DONOR_MISSING; assert the
    # non-destructive invariants hold regardless.
    assert result["device_contact"] == "none"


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
        "am2-s19jpro-zynq", payload_path=payload, device=None,
        output_path=img, dry_run=False,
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
        "am2-s19jpro-zynq", payload_path=payload, device="/dev/sdz",
        output_path=img, dry_run=False, yes=True,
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
        "am2-s19jpro-zynq", payload_path=payload, dry_run=False,
    )
    assert result["sd_first_state"] == SdFirstState.ARTIFACT_OUTPUT_REQUIRED
    assert result["write_outcome"] == "not_attempted"


def test_build_failure_does_not_attempt_write(monkeypatch, tmp_path):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"\x27\x05\x19\x56rest")
    img = tmp_path / "out.img"

    failed = FromVnishPlan(
        sku="s19j-xil", resolved_sku="s19j-xil", family="xil",
        outcome=BuildOutcome.PAYLOAD_INVALID.value, supported=True,
        message="PAYLOAD MAGIC", detail="No image built",
    )
    monkeypatch.setattr(sfi, "build_from_vnish", lambda *a, **k: failed)

    def _boom(*a, **k):  # pragma: no cover
        raise AssertionError("failed build -> must not write")

    monkeypatch.setattr(sfi, "write_sdcard", _boom)

    result = plan_sd_first_install(
        "am2-s19jpro-zynq", payload_path=payload, output_path=img, dry_run=False,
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
    ["am2-s19jpro-zynq", "am2-s19pro", "am2-s21-hydro", "am2-t21"],
)
def test_all_xil_splice_targets_without_payload_are_analysis_only(board_target):
    result = plan_sd_first_install(board_target, payload_path=None, dry_run=True)
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_REQUIRED
    assert result["supported"] is False
    assert result["device_contact"] == "none"
    assert result["proof_scope"] == "local_artifact_only"
    assert "not authorized" in result["next_step"].lower()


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


def test_s9_refuses_before_build_when_external_media_policy_is_missing(
    monkeypatch, tmp_path
):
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
    result = plan_sd_first_install(
        "am1-s9", payload_path=boot_dir, device="/dev/sdz", dry_run=True
    )
    assert result["sd_first_state"] == SdFirstState.DRY_RUN_READY
    assert result["write_outcome"] == "not_attempted_dry_run"
    assert result["device_contact"] == "none"
    assert "JP4" in result["next_step"]


def test_held_s9_private_beta_bundle_passes_exact_identity_preflight():
    release = (
        Path(__file__).resolve().parents[2]
        / "dcentos"
        / "releases"
        / "private-beta"
        / "s9-private-beta-2026-04-15"
    )
    assert release.is_dir()

    result = plan_sd_first_install(
        "am1-s9", payload_path=release, device="/dev/sdz", dry_run=True
    )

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
            success=True, bytes_written=16, sha256_match=True, duration_s=0.1,
            platform="linux", device=device, image_path=str(img_path),
        )

    monkeypatch.setattr(sfi, "write_sdcard", _fake_write)

    result = plan_sd_first_install(
        "am1-s9", payload_path=boot_dir, device="/dev/sdz",
        output_path=img, dry_run=False, yes=True,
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
        "am1-s9", payload_path=boot_dir, device=None,
        output_path=img, dry_run=False,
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
        "am1-s9", payload_path=boot_dir, device="/dev/sdz",
        output_path=img, dry_run=False,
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
