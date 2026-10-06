# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dcent_toolbox.core.dcentos_install_matrix import (
    EnablementMatrixError,
    bundled_enablement_matrix_path,
    external_media_write_allowed,
    load_enablement_matrix,
    persistent_update_allowed,
    policy_for,
    public_beta_board_targets,
)


def test_bundled_matrix_is_present_and_matches_rust_generated_copy() -> None:
    bundled = bundled_enablement_matrix_path()
    assert bundled.is_file()
    monorepo = (
        Path(__file__).resolve().parents[2]
        / "dcentos"
        / "docs"
        / "architecture"
        / "hardware_enablement_matrix.json"
    )
    assert monorepo.is_file()
    assert json.loads(bundled.read_text(encoding="utf-8")) == json.loads(
        monorepo.read_text(encoding="utf-8")
    )


def test_canonical_target_ids_are_exact_not_silently_aliased() -> None:
    rows = load_enablement_matrix()
    assert public_beta_board_targets(rows) == ("am1-s9",)
    assert policy_for("am2-s19j", rows) is not None
    assert policy_for("am2-s19jpro", rows) is None
    assert policy_for("am3-s19k", rows) is not None
    # R10 board-join 2026-09-12: am3-s19kpro (the deployed S19k Pro NoPic
    # identity) is its OWN registered row — exact, not silently aliased onto
    # am3-s19k — and it fails closed on every install facet.
    s19kpro = policy_for("am3-s19kpro", rows)
    assert s19kpro is not None
    assert s19kpro.install_authorization == "denied"
    assert s19kpro.public_beta_install is False
    assert s19kpro.persistent_update_allowed is False
    assert s19kpro != policy_for("am3-s19k", rows)


def test_am2_public_update_does_not_claim_vendor_source_first_install() -> None:
    rows = load_enablement_matrix()
    am2 = policy_for("am2-s19j", rows)
    assert am2 is not None
    assert am2.install_authorization == "public_beta"
    assert am2.persistent_update_allowed
    assert not am2.public_beta_install
    assert am2.external_media_mode == "boot_only"
    assert am2.external_media_maturity == "artifact_generated"
    assert am2.external_media_authorization == "lab_only"
    assert external_media_write_allowed("am2-s19j", rows)


def test_external_media_facets_are_independent_from_sysupgrade() -> None:
    rows = load_enablement_matrix()
    s9 = policy_for("am1-s9", rows)
    assert s9 is not None
    assert s9.external_media_mode == "boot_only"
    assert s9.external_media_maturity == "boot_witnessed"
    assert s9.external_media_authorization == "public_beta"
    assert s9.external_media_write_allowed

    bb = policy_for("am3-bb-s19jpro", rows)
    assert bb is not None
    assert bb.external_media_mode == "boot_only"
    assert bb.external_media_maturity == "media_written"
    assert bb.external_media_authorization == "lab_only"
    assert bb.external_media_write_allowed
    assert not bb.persistent_update_allowed

    aml = policy_for("am3-s21", rows)
    assert aml is not None
    assert aml.external_media_mode == "none"
    assert aml.external_media_maturity == "not_implemented"
    assert aml.external_media_authorization == "denied"
    assert not external_media_write_allowed("am3-s21", rows)


def test_s19k_persistent_update_is_a_guarded_lab_lane() -> None:
    # 2026-08-28 C1 convergence re-pin: the committed S19k descriptor
    # (AMLOGIC_S19K_GUARDED_ENABLEMENT, commit 13915439a) moved the S19k
    # persistent-update facet from flat `not_implemented` to the GUARDED lab
    # lane: update_maturity experimental, recovery evidence_only, install
    # authorization still lab_only. The stale committed matrix docs (and this
    # test's old pins) lagged that commit; the docs were regenerated via
    # scripts/export_install_matrix.ps1 so the Rust drift gate
    # (committed_install_matrix_*_matches_generator) is green again and this
    # test now pins the guarded truth. Safety fences that still hold:
    # lab-only authority (no public beta, no external media, no NAND/eMMC
    # writer authority from this facet), and the target-side sysupgrade path
    # keeps its own deploy-lock/identity guards.
    rows = load_enablement_matrix()
    s19k = policy_for("am3-s19k", rows)
    assert s19k is not None
    assert s19k.update_mechanism == "host_rootfs_window"
    assert s19k.update_maturity == "experimental"
    assert s19k.install_authorization == "lab_only"
    assert s19k.recovery_maturity == "evidence_only"
    assert s19k.artifact_kind == "sysupgrade"
    assert s19k.artifact_maturity == "experimental"
    assert s19k.install_authorized
    assert s19k.persistent_update_allowed
    assert persistent_update_allowed("am3-s19k", rows)
    # The guarded lane never widens into public or removable-media authority.
    assert not s19k.public_beta_install
    assert s19k.external_media_mode == "none"
    assert s19k.external_media_authorization == "denied"
    assert not external_media_write_allowed("am3-s19k", rows)


def test_cv1835_has_no_artifact_or_install_lane() -> None:
    rows = load_enablement_matrix()
    cv = policy_for("cv1835-s19jpro", rows)
    assert cv is not None
    assert cv.storage_topology == "single_slot"
    assert cv.artifact_kind == "none"
    assert cv.artifact_maturity == "not_implemented"
    assert cv.update_maturity == "not_implemented"
    assert cv.install_authorization == "denied"
    assert cv.recovery_maturity == "not_implemented"
    assert cv.external_media_mode == "none"
    assert not cv.external_media_write_allowed
    assert not cv.installable_artifact
    assert not persistent_update_allowed("cv1835-s19jpro", rows)
    assert not persistent_update_allowed("cv1835-future", rows)


@pytest.mark.parametrize("target", ["am2-t19"])
def test_metadata_only_target_has_no_artifact_or_install_lane(target: str) -> None:
    rows = load_enablement_matrix()
    policy = policy_for(target, rows)
    assert policy is not None
    assert policy.update_maturity == "not_implemented"
    assert policy.install_authorization == "denied"
    assert policy.artifact_kind == "none"
    assert policy.artifact_maturity == "not_implemented"
    assert not policy.installable_artifact
    assert not persistent_update_allowed(target, rows)


@pytest.mark.parametrize("target", ["am3-s19xp", "am3-s19jxp"])
def test_x19xp_amlogic_package_artifacts_grant_no_writer_authority(target: str) -> None:
    rows = load_enablement_matrix()
    policy = policy_for(target, rows)
    assert policy is not None
    assert policy.storage_topology == "unknown"
    assert policy.update_mechanism == "none"
    assert policy.update_maturity == "not_implemented"
    assert policy.install_authorization == "denied"
    assert policy.artifact_kind == "sysupgrade"
    assert policy.artifact_maturity == "experimental"
    # ``installable_artifact`` is the legacy format-presence predicate; the
    # independent authorization and update facets keep this package unwritable.
    assert policy.installable_artifact
    assert not policy.install_authorized
    assert not policy.persistent_update_allowed
    assert not policy.external_media_write_allowed


@pytest.mark.parametrize(
    "invalid_update_mechanism",
    ["future_updater", "ZYNQ_UBI_FW_SETENV", ""],
)
def test_unknown_update_mechanism_fails_closed(
    tmp_path: Path, invalid_update_mechanism: str
) -> None:
    data = json.loads(bundled_enablement_matrix_path().read_text(encoding="utf-8"))
    data["targets"][0]["update_mechanism"] = invalid_update_mechanism
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(EnablementMatrixError, match=r"update_mechanism"):
        load_enablement_matrix(path)


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [("family", "future_soc"), ("transport", "future_bus")],
)
def test_unknown_typed_identity_value_fails_closed(
    tmp_path: Path, field: str, invalid_value: str
) -> None:
    data = json.loads(bundled_enablement_matrix_path().read_text(encoding="utf-8"))
    data["targets"][0][field] = invalid_value
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(EnablementMatrixError, match=field):
        load_enablement_matrix(path)


def test_none_update_mechanism_remains_a_valid_typed_value(tmp_path: Path) -> None:
    data = json.loads(bundled_enablement_matrix_path().read_text(encoding="utf-8"))
    cv1835 = next(row for row in data["targets"] if row["board_target"] == "cv1835-s19jpro")
    cv1835["update_mechanism"] = "none"
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    row = policy_for("cv1835-s19jpro", load_enablement_matrix(path))
    assert row is not None
    assert row.update_mechanism == "none"


@pytest.mark.parametrize(
    "non_writer",
    ["none", "emmc_content_selector_evidence_only", "sd_image"],
)
def test_non_writer_cannot_authorize_persistent_sysupgrade(tmp_path: Path, non_writer: str) -> None:
    data = json.loads(bundled_enablement_matrix_path().read_text(encoding="utf-8"))
    data["targets"][0]["update_mechanism"] = non_writer
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(EnablementMatrixError, match=r"persistent_update_allowed"):
        load_enablement_matrix(path)


@pytest.mark.parametrize(
    "document",
    [
        '{"schema":1,"schema":1,"targets":[]}',
        ('{"schema":1,"targets":[{"board_target":"am1-s9","board_target":"am2-s19j"}]}'),
    ],
)
def test_duplicate_json_object_keys_fail_closed(tmp_path: Path, document: str) -> None:
    path = tmp_path / "matrix.json"
    path.write_text(document, encoding="utf-8")

    with pytest.raises(EnablementMatrixError, match=r"duplicate JSON object key"):
        load_enablement_matrix(path)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda data: data.update(schema=1),
        lambda data: data["targets"][0].pop("artifact_kind"),
        lambda data: data["targets"][0].update(update_maturity="maybe"),
        lambda data: data["targets"][0].update(public_beta_install="1"),
        lambda data: data["targets"][0].update(install_authorization="lab_only"),
        lambda data: data["targets"][0].update(persistent_update_allowed=False),
        lambda data: data["targets"][0].update(artifact_kind="none"),
        lambda data: data["targets"][0].update(artifact_maturity="not_implemented"),
        lambda data: data["targets"][0].update(external_media_mode="none"),
        lambda data: data["targets"][0].update(external_media_maturity="not_implemented"),
        lambda data: data["targets"][0].update(external_media_write_allowed=False),
        lambda data: data["targets"][0].update(external_media_authorization="denied"),
        lambda data: data["targets"].append(dict(data["targets"][0])),
    ],
)
def test_matrix_schema_and_invariants_fail_closed(tmp_path: Path, mutation) -> None:
    data = json.loads(bundled_enablement_matrix_path().read_text(encoding="utf-8"))
    mutation(data)
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(EnablementMatrixError):
        load_enablement_matrix(path)
