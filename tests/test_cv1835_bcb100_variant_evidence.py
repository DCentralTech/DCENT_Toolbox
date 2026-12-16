# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Focused no-contact checks for the CV1835/BCB100 variant inventory."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import socket
import subprocess

import pytest

from dcent_toolbox.core import cv1835_bcb100_variant_evidence as evidence
from dcent_toolbox.core.cv1835_bcb100_variant_evidence import (
    Cv1835VariantEvidenceError,
    analyze_cv1835_bcb100_variant_evidence,
)


REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(scope="module")
def inventory():
    return analyze_cv1835_bcb100_variant_evidence(REPO_ROOT)


def test_exact_held_cv_variant_inventory_is_model_scoped(inventory) -> None:
    observed = {
        (item.model, item.version, item.platform) for item in inventory.runtime_artifacts
    }

    assert observed == {
        ("Antminer S19 (88)", "1.2.6-rc5", "cv"),
        ("Antminer S19 (126)", "1.2.6-rc5", "cv"),
        ("Antminer S19J", "1.2.6-rc5", "cv"),
        ("Antminer S19j+", "1.2.6-rc5", "cv"),
        ("Antminer S19k Pro", "1.2.6", "cv"),
        ("Antminer S19 XP", "1.2.6", "cv"),
        ("Antminer S19 XP", "1.2.7", "cv"),
        ("Antminer T21", "1.2.6", "cv"),
    }
    assert all(
        item.state == "exact-model-scoped-cv-runtime-overlay"
        for item in inventory.runtime_artifacts
    )
    assert all(
        item.physical_board_identity_proven is False
        and item.runtime_execution_authorized is False
        for item in inventory.runtime_artifacts
    )
    assert {item.model_key for item in inventory.runtime_artifacts} == {
        "s19-88",
        "s19-126",
        "s19j",
        "s19j-plus",
        "s19kpro",
        "s19xp",
        "t21",
    }
    assert not any("s19jpro" in item.evidence_id for item in inventory.runtime_artifacts)


def test_shared_helpers_are_proven_but_do_not_create_executor_inheritance(
    inventory,
) -> None:
    helper_sets = {
        (item.boot_helper_sha256, item.bootos_sha256, item.updateos_sha256)
        for item in inventory.runtime_artifacts
    }

    assert helper_sets == {
        (
            evidence.SHARED_BOOT_HELPER_SHA256,
            evidence.SHARED_BOOTOS_SHA256,
            evidence.SHARED_UPDATEOS_SHA256,
        ),
        (
            evidence.SHARED_BOOT_HELPER_SHA256,
            "89efcb62882d6d7c2a5f000fb982b6f57a01932da323a1ecf7619e0792d989a3",
            "c082f5fd41d953958a5f0d0136cf0d039ec6910edac6f625cb7f3f89183463a6",
        ),
    }
    rendered = json.dumps(inventory.to_dict()).lower()
    assert "do not authorize inheritance" in rendered
    assert '"install_authorized": true' not in rendered
    assert '"runtime_execution_authorized": true' not in rendered


def test_recovery_bundles_are_components_not_sd_images(inventory) -> None:
    assert {item.model for item in inventory.recovery_bundles} == {
        "Antminer S19 Pro",
        "Antminer S19j XP",
        "Antminer S19k Pro",
        "Antminer S19 XP",
        "Antminer T21",
    }
    for bundle in inventory.recovery_bundles:
        assert bundle.state == "exact-model-scoped-held-emmc-components"
        assert bundle.partition_labels == (
            "kernel",
            "marker",
            "minerfs",
            "sig",
            "config",
            "miner",
            "nvdata",
        )
        assert bundle.physical_partition_size_kib == 3_700_000
        assert bundle.partition_start_lbas == (
            ("kernel", 8192),
            ("marker", 40960),
            ("minerfs", 43008),
            ("sig", 108544),
            ("config", 112640),
            ("miner", 130464),
            ("nvdata", 148288),
        )
        assert {(item.member, item.image_name) for item in bundle.cimg_members} == {
            ("boot.emmc", "kernel"),
            ("gpt.img", "gpt"),
            ("minerfs.gz", "minerfs"),
            ("sig.bin", "sig"),
        }
        assert all(item.payload_size > 0 for item in bundle.cimg_members)
        assert all(
            item.container_payload_size == item.payload_size + 64
            and item.crc32_verified is True
            for item in bundle.cimg_members
        )
        assert {
            (item.member, item.destination_lba, item.inner_format)
            for item in bundle.cimg_members
        } == {
            ("boot.emmc", 8192, "u-boot-fit"),
            ("gpt.img", 0, "gpt-disk-prefix"),
            ("minerfs.gz", 43008, "gzip"),
            ("sig.bin", 108544, "pem-public-key-bundle"),
        }
        assert bundle.standalone_sd_disk_image is False
        assert bundle.bootstrap_transport_proven is False
        assert bundle.signature_verified is False
        assert bundle.recovery_write_authorized is False

    by_model = {item.model: item for item in inventory.recovery_bundles}
    assert by_model["Antminer S19 Pro"].minerfs_identity_state == (
        "generic-cvctrl-family-string"
    )
    for model in (
        "Antminer S19j XP",
        "Antminer S19k Pro",
        "Antminer S19 XP",
        "Antminer T21",
    ):
        assert by_model[model].minerfs_identity_state == "exact-model-string"
        assert model in by_model[model].minerfs_compile_time


def test_s19k_and_t21_similarity_is_precise_not_generalized(inventory) -> None:
    by_model = {item.model: dict(item.member_sha256) for item in inventory.recovery_bundles}
    s19k = by_model["Antminer S19k Pro"]
    t21 = by_model["Antminer T21"]

    assert s19k["gpt.img"] == t21["gpt.img"]
    assert s19k["ramboot.itb"] == t21["ramboot.itb"]
    for distinct in ("boot.emmc", "fip.bin", "minerfs.gz", "sig.bin"):
        assert s19k[distinct] != t21[distinct]


def test_t19_and_s21_remain_exact_cv_gaps_with_non_cv_negative_controls(
    inventory,
) -> None:
    rows = {item.model: item for item in inventory.model_coverage}

    assert rows["Antminer T19"].cv1835_artifact_state == (
        "no-exact-model-scoped-cv-artifact-held"
    )
    assert rows["Antminer T19"].held_non_cv_artifact_ids == (
        "t19-awesome-1.2.6-xil-nand",
    )
    assert rows["Antminer S21"].cv1835_artifact_state == (
        "no-exact-model-scoped-cv-artifact-held"
    )
    assert rows["Antminer S21"].held_non_cv_artifact_ids == (
        "s21-awesome-1.2.6-aml-nand",
        "s21-awesome-1.2.7-aml-nand",
    )
    assert rows["Antminer T19"].runtime_artifact_ids == ()
    assert rows["Antminer S21"].recovery_bundle_ids == ()


def test_bcb100_scope_covers_non_hydro_s19_not_t_or_s21(inventory) -> None:
    rows = {item.model: item for item in inventory.model_coverage}

    assert inventory.bcb100_scope.vendor_declared_scope == "all S19 models"
    assert inventory.bcb100_scope.excluded_scope == "Hydro models"
    assert inventory.bcb100_scope.source_sha256 == (
        "4101de051dc609c26ef1beaa094c9a745c038849482a2e26c9661dd08e6977a9"
    )
    assert inventory.bcb100_scope.bootable_dcentos_bytes_held is False
    assert inventory.bcb100_scope.model_specific_dcentos_boot_proven is False
    for model in (
        "Antminer S19 Pro",
        "Antminer S19j XP",
        "Antminer S19k Pro",
        "Antminer S19 XP",
    ):
        assert rows[model].bcb100_scope_state == (
            "vendor-declared-compatible-non-hydro-s19-family"
        )
    for model in ("Antminer T19", "Antminer T21", "Antminer S21"):
        assert rows[model].bcb100_scope_state == (
            "outside-vendor-declared-s19-family"
        )


def test_inventory_has_no_contact_or_mutation_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("variant evidence inventory attempted external execution")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)

    result = analyze_cv1835_bcb100_variant_evidence(REPO_ROOT)

    assert result.device_contact == "none"
    assert result.network_contact == "none"
    assert result.execution_state == "not_started"
    assert result.raw_device_reachable is False
    assert result.install_authorized is False
    assert result.recovery_write_authorized is False
    assert any("raw block device" in item for item in result.forbidden_actions)


def test_top_level_hash_mismatch_refuses_before_archive_interpretation(
    tmp_path: Path,
) -> None:
    profile = replace(
        evidence._RUNTIME_PROFILES[0],
        relative_path=Path("tampered.tar.gz"),
    )
    (tmp_path / profile.relative_path).write_bytes(b"not an archive")

    with pytest.raises(Cv1835VariantEvidenceError, match="SHA256 mismatch"):
        evidence._inspect_runtime_profile(tmp_path, profile)


def test_vnishfarm_runtime_rows_carry_no_recovery_components_or_authority(inventory) -> None:
    runtime = {item.model: item for item in inventory.runtime_artifacts if item.version == "1.2.6-rc5"}
    coverage = {item.model: item for item in inventory.model_coverage}
    assert len(runtime) == 4
    assert len({row.archive_sha256 for row in runtime.values()}) == 4
    assert len({row.overlay_sha256 for row in runtime.values()}) == 4
    assert len({row.fw_info_sha256 for row in runtime.values()}) == 4
    for model, artifact in runtime.items():
        row = coverage[model]
        assert row.runtime_artifact_ids == (artifact.evidence_id,)
        assert row.recovery_bundle_ids == ()
        assert row.recovery_planning_ceiling == "no exact model-scoped CV1835 recovery bundle held"
        assert artifact.install_type == "nand"
        assert artifact.platform == "cv"
        assert artifact.physical_board_identity_proven is False
        assert artifact.runtime_execution_authorized is False


@pytest.mark.parametrize("wanted,crossed", (
    ("s19-88", "s19-126"), ("s19-126", "s19-88"),
    ("s19-88", "s19j-plus"), ("s19j-plus", "s19-88"),
    ("s19-126", "s19j-plus"), ("s19j-plus", "s19-126"),
    ("s19j", "s19j-plus"), ("s19j-plus", "s19j"),
))
def test_genuine_vnishfarm_cv_sibling_fails_archive_pin_and_model(wanted, crossed):
    profiles = {profile.model_key: profile for profile in evidence._RUNTIME_PROFILES
                if profile.version == "1.2.6-rc5"}
    profile, sibling = profiles[wanted], profiles[crossed]
    assert evidence.inspect_cv1835_runtime_archive(
        REPO_ROOT / profile.relative_path, profile.evidence_id,
    ).model_key == wanted
    swapped = replace(profile, relative_path=sibling.relative_path)
    with pytest.raises(Cv1835VariantEvidenceError, match="SHA256 mismatch"):
        evidence.inspect_cv1835_runtime_archive(REPO_ROOT / sibling.relative_path, profile.evidence_id)
    # Exercise the independent identity guard with all genuine sibling byte pins.
    swapped = replace(swapped, archive_sha256=sibling.archive_sha256, overlay_sha256=sibling.overlay_sha256,
                      fw_info_sha256=sibling.fw_info_sha256)
    with pytest.raises(Cv1835VariantEvidenceError, match="fw-info identity mismatch"):
        evidence._inspect_runtime_profile(REPO_ROOT, swapped)


def test_cimg_parser_refuses_length_and_label_mismatch() -> None:
    malformed_length = (
        b"CIMG"
        + struct_pack_header(container_size=2, image_name=b"kernel")
        + b"x"
    )
    with pytest.raises(Cv1835VariantEvidenceError, match="container length"):
        evidence._parse_cimg("boot.emmc", malformed_length, "0" * 64)

    wrong_name = (
        b"CIMG"
        + struct_pack_header(container_size=65, image_name=b"minerfs")
        + b"x"
    )
    with pytest.raises(Cv1835VariantEvidenceError, match="image name mismatch"):
        evidence._parse_cimg("boot.emmc", wrong_name, "0" * 64)


def struct_pack_header(*, container_size: int, image_name: bytes) -> bytes:
    """Build bytes 4..127 of the bounded CIMG header used by the test."""

    import struct

    return (
        struct.pack("<IIII", 1, 64, 1, container_size)
        + image_name.ljust(44, b"\x00")
        + struct.pack("<IIII", 1, 1, 8192, 0)
        + (b"\x00" * 48)
    )
