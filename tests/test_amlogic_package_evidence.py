"""Fail-closed tests for the bounded A113D package evidence inventory."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from dcent_toolbox.bmu import parse_single_bmu
from dcent_toolbox.core.amlogic_install_probe import MODEL_PROFILES
from dcent_toolbox.core.amlogic_package_evidence import (
    AMLOGIC_PACKAGE_EVIDENCE,
    LockEvidenceStatus,
    PackageEvidenceStatus,
    assess_amlogic_lock_state,
    assess_amlogic_package_model,
)


FIXTURE = Path(__file__).parent / "fixtures" / "amlogic_package_evidence" / "cases.json"
_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_S21PLUS_RECEIPTS = (
    (
        "fw_info",
        Path(
            "research/extractions/re-armada/"
            "vnish-1.2.7-s21plus-aml-nand-v1.2.7-install/rootfs/etc/fw-info"
        ),
        "439e6091a5aca734bcc5231e04b1c4afb15e3dec14f82fe56395813e30d85dbe",
    ),
    (
        "stock_air_bmu",
        Path("Latest Bitmain FW/FR-1.15(250422-S21+).bmu"),
        "d2a511bacb9ae8817706bd4ce9a2298b084f9d82b29495288e28b03cfa95a548",
    ),
    (
        "bosminer_model_list",
        Path(
            "research/extractions/s19k/live-probe-78-2026-04-29/03-bosminer/model-list.json"
        ),
        "c79f56e2d2a3f1e593b21d8a79a5364b2997e76f09b2ee9167fac64d1bf7dfe0",
    ),
    (
        "epic_hashboard_db",
        Path(
            "internal development notes"
        ),
        "ee95c052537ca91fdb7594ae3c0cf1d35911de39435836841e8ed79fb0dd633d",
    ),
    (
        "vnish_thermal",
        Path(
            "research/re-armada-2026-04-25/thermal-vnish-1.2.7-s21plus-aml-nand.md"
        ),
        "81a9b62f59b8d79e2e80cf3c8b20c757fafb08382d7130a201bc9df9b1dfc3ff",
    ),
    (
        "vnish_power",
        Path(
            "research/re-armada-2026-04-25/"
            "power-vnish-1.2.7-s21plus-aml-nand-v1.2.7-install.md"
        ),
        "1b7ca795cff88161b9c686bec3aeb22f122ce4acd92e8196fb5a98bb35d07221",
    ),
)


def _cases():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", _cases(), ids=lambda case: case["model_id"])
def test_exact_missing_target_assessment_explains_proof_ceiling(case) -> None:
    assessment = assess_amlogic_package_model(case["input"])
    payload = assessment.to_dict()

    assert assessment.model_id == case["model_id"]
    assert assessment.status.value == case["status"]
    assert case["blocker"] in " ".join(assessment.blockers)
    assert case["claim"] in json.dumps(payload["claims"])
    assert assessment.package_target is None
    assert assessment.package_build_authorized is False
    assert assessment.install_authorized is False
    assert assessment.persistent_update_authorized is False
    assert assessment.pcb_inferred is False
    assert assessment.device_contact == "none"
    assert assessment.destructive_execution is False


def test_every_inventory_row_is_non_executing_and_has_bounded_proof() -> None:
    assert set(AMLOGIC_PACKAGE_EVIDENCE) == {
        "s9",
        "s19",
        "s19-88",
        "s19-126",
        "s19pro",
        "s19j",
        "s19jpro",
        "s19jproa",
        "s19jproplus",
        "s19xp",
        "s19jxp",
        "s19kpro",
        "s21",
        "s21plus",
        "s21pro",
        "s21xp",
        "t21",
    }
    for model_id, assessment in AMLOGIC_PACKAGE_EVIDENCE.items():
        assert assessment.model_id == model_id
        assert assessment.status is not PackageEvidenceStatus.REFUSED_UNKNOWN_MODEL
        assert assessment.claims
        assert assessment.blockers
        assert assessment.required_evidence
        assert all(claim.refs for claim in assessment.claims)
        assert not assessment.install_authorized
        assert not assessment.persistent_update_authorized
        assert not assessment.pcb_inferred


def test_package_assessment_covers_every_route_probe_model_without_target_drift() -> None:
    assert set(MODEL_PROFILES) <= set(AMLOGIC_PACKAGE_EVIDENCE)
    for model_id, profile in MODEL_PROFILES.items():
        assessment = AMLOGIC_PACKAGE_EVIDENCE[model_id]
        assert assessment.package_target == profile.dcent_package_target
        expected_build_authority = bool(profile.dcent_package_target) and model_id != "t21"
        assert assessment.package_build_authorized is expected_build_authority


def test_unknown_model_refuses_without_family_or_substring_fallback() -> None:
    for model in ("S21+ Hydro", "S21 Plus Maybe", "S19 XP Hydro"):
        assessment = assess_amlogic_package_model(model)
        assert assessment.status is PackageEvidenceStatus.REFUSED_UNKNOWN_MODEL
        assert assessment.claims == ()
        assert "fallback is forbidden" in assessment.blockers[0]


@pytest.mark.parametrize(
    ("label", "model_id", "target", "asic"),
    (
        ("S19j Pro", "s19jpro", "am3-s19jpro-aml", "BM1362"),
        ("S19j Pro+", "s19jproplus", "am3-s19jproplus", "BM1362"),
        ("S19j Pro A", "s19jproa", "am3-s19jproa", "BM1362"),
        ("Antminer S19 XP", "s19xp", "am3-s19xp", "BM1366"),
        ("Antminer S19j XP", "s19jxp", "am3-s19jxp", "BM1366"),
        ("S19k Pro", "s19kpro", "am3-s19k", "BM1366"),
        ("S21", "s21", "am3-s21", "BM1368"),
        ("S21 Pro", "s21pro", "am3-s21pro", "BM1370"),
        ("S21 XP", "s21xp", "am3-s21xp", "BM1370"),
    ),
)
def test_implemented_targets_are_buildable_but_never_install_authority(
    label, model_id, target, asic
) -> None:
    assessment = assess_amlogic_package_model(label)

    assert assessment.model_id == model_id
    assert assessment.status is PackageEvidenceStatus.EXPERIMENTAL_PACKAGE_TARGET
    assert assessment.package_target == target
    assert assessment.package_build_authorized is True
    assert any(claim.dimension == "asic" and claim.value == asic for claim in assessment.claims)
    assert assessment.blockers
    assert assessment.required_evidence
    assert assessment.install_authorized is False
    assert assessment.persistent_update_authorized is False
    assert assessment.device_contact == "none"
    assert assessment.destructive_execution is False


def test_t21_retains_noninstallable_recipe_without_build_or_writer_authority() -> None:
    assessment = assess_amlogic_package_model("T21")
    assert assessment.model_id == "t21"
    assert assessment.package_target == "am3-t21"
    assert assessment.package_build_authorized is False
    assert assessment.install_authorized is False
    assert assessment.persistent_update_authorized is False
    assert any(
        claim.dimension == "package_target"
        and claim.disposition == "retained_noninstallable_recipe"
        for claim in assessment.claims
    )
    assert "persistent installer explicitly refuse T21" in " ".join(assessment.blockers)


def test_plain_s19_is_a_typed_ambiguity_not_a_variant_guess() -> None:
    assessment = assess_amlogic_package_model("Antminer S19")

    assert assessment.status is PackageEvidenceStatus.REFUSED_AMBIGUOUS_MODEL
    assert assessment.package_target is None
    assert "S19 (88)" in assessment.blockers[0]
    assert "S19 (126)" in assessment.blockers[0]


def test_s9_delegates_out_of_amlogic_without_family_guessing() -> None:
    assessment = assess_amlogic_package_model("S9")

    assert assessment.status is PackageEvidenceStatus.REFUSED_WRONG_CONTROLLER_FAMILY
    assert "Zynq AM1" in assessment.blockers[0]
    assert assessment.package_build_authorized is False


@pytest.mark.parametrize(
    ("value", "epoch", "status"),
    (
        ("2024-02-29", "pre_lock", LockEvidenceStatus.PRE_LOCK_NEEDS_UNIT_EVIDENCE),
        ("2024-03-01", "usb_window", LockEvidenceStatus.USB_WINDOW_NEEDS_HANDLER_EVIDENCE),
        ("2025-08-31", "usb_window", LockEvidenceStatus.USB_WINDOW_NEEDS_HANDLER_EVIDENCE),
        ("2025-09-01", "usb_blocked", LockEvidenceStatus.LATE_LOCK_REFUSED),
        ("september-2025-plus", "usb_blocked", LockEvidenceStatus.LATE_LOCK_REFUSED),
        ("unknown", "unknown", LockEvidenceStatus.REFUSED_UNKNOWN_EPOCH),
    ),
)
def test_lock_epoch_guidance_never_grants_generic_recovery_or_install(value, epoch, status) -> None:
    assessment = assess_amlogic_lock_state(value)

    assert assessment.epoch == epoch
    assert assessment.status is status
    assert assessment.generic_usb_recovery_authorized is False
    assert assessment.install_authorized is False
    assert assessment.persistent_update_authorized is False
    assert assessment.device_contact == "none"
    assert assessment.destructive_execution is False
    assert assessment.blockers
    assert assessment.required_evidence


def test_late_lock_explicitly_refuses_model_package_override() -> None:
    assessment = assess_amlogic_lock_state("2025-12-01")

    assert assessment.status is LockEvidenceStatus.LATE_LOCK_REFUSED
    assert "does not override" in " ".join(assessment.blockers)
    assert "already-held root shell" in " ".join(assessment.required_evidence)


def test_s19jproplus_now_has_dedicated_package_target() -> None:
    assessment = assess_amlogic_package_model("S19j Pro+")

    assert any(claim.dimension == "asic" and claim.value == "BM1362" for claim in assessment.claims)
    assert assessment.status is PackageEvidenceStatus.EXPERIMENTAL_PACKAGE_TARGET
    assert assessment.package_target == "am3-s19jproplus"
    assert assessment.package_build_authorized is True
    assert assessment.install_authorized is False


def test_s19jxp_raw_bmu_and_runtime_now_has_dedicated_package_target() -> None:
    assessment = assess_amlogic_package_model("S19j XP")

    assert any(claim.dimension == "asic" and claim.value == "BM1366" for claim in assessment.claims)
    assert assessment.status is PackageEvidenceStatus.EXPERIMENTAL_PACKAGE_TARGET
    assert assessment.package_target == "am3-s19jxp"
    assert assessment.package_build_authorized is True
    assert assessment.install_authorized is False


def test_s21plus_records_bm1370_ceiling_without_runtime_selection() -> None:
    assessment = assess_amlogic_package_model("Antminer S21+")
    claims = {(claim.dimension, claim.value) for claim in assessment.claims}

    assert assessment.status is PackageEvidenceStatus.REFUSED_MISSING_PACKAGE_TARGET
    assert (
        "asic_topology",
        "BM1370; 55 chips per hashboard; 11 domains with 5 chips per domain",
    ) in claims
    rejected_bm1368 = next(
        claim for claim in assessment.claims if claim.dimension == "rejected_asic_derivative"
    )
    assert "BM1368" in rejected_bm1368.value
    assert rejected_bm1368.disposition == "rejected_stale_misclassified_not_selector"
    assert not any(
        claim.dimension in {"asic", "asic_topology"} and "BM1368" in claim.value
        for claim in assessment.claims
    )
    assert any(
        claim.dimension == "hashboard_variant_possibilities"
        and "not the identity of an unobserved unit" in claim.value
        for claim in assessment.claims
    )
    assert any(
        claim.dimension == "hashboard_sensor_candidate_observations"
        and "VNish-derived candidates" in claim.value
        and "unresolved against ePIC-transcribed" in claim.value
        for claim in assessment.claims
    )
    assert any(
        claim.dimension == "voltage_controller_candidates"
        and claim.disposition == "unresolved_cross_scope"
        for claim in assessment.claims
    )
    assert any(
        claim.dimension == "psu_candidates" and claim.disposition == "unresolved_cross_scope"
        for claim in assessment.claims
    )
    voltage_claim = next(
        claim for claim in assessment.claims if claim.dimension == "voltage_controller_candidates"
    )
    psu_claim = next(claim for claim in assessment.claims if claim.dimension == "psu_candidates")
    assert any(
        "power-vnish-1.2.7-s21plus-aml-nand-v1.2.7-install.md:34#sha256=" in ref
        for ref in voltage_claim.refs
    )
    assert any(
        "power-vnish-1.2.7-s21plus-aml-nand-v1.2.7-install.md:19#sha256=" in ref
        for ref in psu_claim.refs
    )
    epic_dimensions = {
        "asic_topology",
        "hashboard_variant_possibilities",
        "hashboard_sensor_candidate_observations",
        "voltage_controller_candidates",
        "psu_candidates",
    }
    for claim in assessment.claims:
        if claim.dimension not in epic_dimensions:
            continue
        assert "the project docs:149" in claim.refs
        assert any(
            ref.startswith("internal development notes")
            for ref in claim.refs
        )
    assert assessment.package_target is None
    assert assessment.package_build_authorized is False
    assert assessment.install_authorized is False
    assert assessment.persistent_update_authorized is False
    assert assessment.device_contact == "none"
    assert assessment.destructive_execution is False


@pytest.mark.parametrize(
    ("receipt_id", "relative_path", "expected_sha256"),
    _HELD_S21PLUS_RECEIPTS,
    ids=[item[0] for item in _HELD_S21PLUS_RECEIPTS],
)
def test_s21plus_held_receipt_hash_kats(
    receipt_id: str, relative_path: Path, expected_sha256: str
) -> None:
    path = _REPO_ROOT / relative_path
    if not path.is_file():
        pytest.skip(f"operator-held S21+ receipt absent: {receipt_id}")

    payload = path.read_bytes()
    if receipt_id in {"vnish_thermal", "vnish_power"}:
        # These acquisition receipts were pinned with CRLF. Git stores the
        # same text with LF on Linux. Keep the original pin and check content
        # in its acquired line-ending format.
        payload = payload.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    assert hashlib.sha256(payload).hexdigest() == expected_sha256
    assert payload


def test_s21plus_held_receipt_semantics_kat() -> None:
    paths = {
        receipt_id: _REPO_ROOT / relative_path
        for receipt_id, relative_path, _expected_sha256 in _HELD_S21PLUS_RECEIPTS
    }
    missing = sorted(receipt_id for receipt_id, path in paths.items() if not path.is_file())
    if missing:
        pytest.skip(f"operator-held S21+ receipts absent: {', '.join(missing)}")

    fw_info = json.loads(paths["fw_info"].read_text(encoding="utf-8"))
    assert fw_info["miner"] == "Antminer S21+"
    assert fw_info["model"] == "s21plus"
    assert fw_info["platform"] == "aml"
    assert fw_info["install_type"] == "nand"

    stock_air_bmu = parse_single_bmu(paths["stock_air_bmu"])
    assert stock_air_bmu.file_size == 16_376_832
    assert stock_air_bmu.header.magic == 0x26
    assert stock_air_bmu.size_matches() is True
    assert stock_air_bmu.file_count_matches() is True
    assert [
        (component.type_id, component.name, component.size)
        for component in stock_air_bmu.header.files
    ] == [(9, "datafile", 16_374_272)]
    datafile = stock_air_bmu.header.files[0]
    with paths["stock_air_bmu"].open("rb") as stream:
        stream.seek(datafile.data_offset)
        datafile_payload = stream.read(datafile.size)
    assert hashlib.sha256(datafile_payload).hexdigest() == (
        "240e0c72a523dd3c88dc9a41354236bfa6ecc35b4f84a9e2324743c90ef315ea"
    )

    model_list = json.loads(paths["bosminer_model_list"].read_text(encoding="utf-8"))
    bosminer_s21plus = next(row for row in model_list if row["name"] == "Antminer S21+")
    assert bosminer_s21plus["control_boards"] == [
        "zynq-bm3-am2",
        "am3-bbb",
        "am3-aml",
        "cvitek-bm1-am2",
        "stm32mp157c-ii1-am2",
    ]
    assert bosminer_s21plus["hashboards"] == ["A3HB70701"]
    assert bosminer_s21plus["chips_layout"] == {
        "name": "BM1370",
        "num_domains": 11,
        "num_per_hb": 55,
        "num_per_domain": 5,
    }

    epic_db = json.loads(paths["epic_hashboard_db"].read_text(encoding="utf-8"))
    for board_name in ("A3HB70701", "A3HB70702", "A3HB70703"):
        row = epic_db[board_name]
        chain = row["chain"]
        assert row["asic"]["asic_id"] == "BM1370"
        assert chain["chain_num"] == 3
        assert chain["chain_asic_num"] == 55
        assert chain["chain_domain_num"] == 11
        assert chain["domain_asic_num"] == 5
        assert chain["eeprom"] == {"i2c_addr": 0x50, "type": "AT24C02D"}
        assert chain["pic"]["type"] == "PIC1704"
        assert chain["pic"]["i2c_addr"] == 0x20
        assert [sensor["iic"] for sensor in chain["pic"]["sensor"]] == [
            0x48,
            0x49,
            0x4A,
            0x4B,
        ]
        assert row["power"]["type"] == "APW17"
        assert row["power"]["i2c_addr"] == 0x10
        assert len(row["fan"]) == 4

    thermal = paths["vnish_thermal"].read_text(encoding="utf-8")
    thermal_rows = {
        line.split("|")[1].strip(" `"): line
        for line in thermal.splitlines()
        if line.startswith("| `A3HB7070")
    }
    assert "| 4 | `via-bus-switch` | `0x4c,0x4c,0x4c,0x4c` |" in thermal_rows["A3HB70701"]
    for board_name in ("A3HB70702", "A3HB70703"):
        assert "| 2 | `direct` | `0x48,0x4c` |" in thermal_rows[board_name]

    power = paths["vnish_power"].read_text(encoding="utf-8")
    assert "APW171215c / APW380 (psu_proto_v2)" in power
    assert "**volt_ctrl mode:** `direct (NoPic)`" in power

    boundary = (
        _REPO_ROOT / "internal development notes"
    ).read_text(encoding="utf-8")
    assert "The ePIC UMC OS corpus — six caveats" in boundary
    assert "Bitmain-derived but ePIC-TRANSCRIBED" in boundary
    assert "The 48-`model_id` roster is v1.22.0-only" in boundary
    assert "all 50 rows declare `PIC1704`" in boundary


def test_s19pro_encrypted_payload_does_not_promote_shared_kernel_equivalence() -> None:
    assessment = assess_amlogic_package_model("s19pro")

    assert any(claim.disposition == "exact_encrypted_container" for claim in assessment.claims)
    assert "shared S21 A113D kernel is not independently proven" in " ".join(assessment.blockers)
