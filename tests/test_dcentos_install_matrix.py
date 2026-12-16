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
    beta_targets = public_beta_board_targets(rows)
    assert len(beta_targets) == 54
    assert "am1-s9" in beta_targets
    assert "am3-s19kpro" in beta_targets
    assert "cv1835-s19jpro" in beta_targets
    assert "am1-t9" not in beta_targets
    assert policy_for("am2-s19j", rows) is not None
    assert policy_for("am2-s19jpro", rows) is None
    assert policy_for("am3-s19k", rows) is not None
    # am3-s19kpro (7-MTD S19k Pro NoPic) stays its OWN registered row — exact,
    # never silently aliased onto 6-MTD am3-s19k.
    s19kpro = policy_for("am3-s19kpro", rows)
    assert s19kpro is not None
    assert s19kpro.update_mechanism == "host_nvdata_ubifs"
    assert s19kpro.install_authorization == "public_beta"
    assert s19kpro.public_beta_install is True
    assert s19kpro.persistent_update_allowed is True
    assert s19kpro != policy_for("am3-s19k", rows)
    # Uncaptured SKUs remain strictly denied.
    gated = policy_for("am1-t9", rows)
    assert gated is not None
    assert gated.install_authorization == "denied"
    assert gated.public_beta_install is False
    assert gated.persistent_update_allowed is False


def test_am2_public_update_does_not_claim_vendor_source_first_install() -> None:
    rows = load_enablement_matrix()
    am2 = policy_for("am2-s19j", rows)
    assert am2 is not None
    assert am2.install_authorization == "public_beta"
    assert am2.persistent_update_allowed
    assert am2.public_beta_install
    assert am2.external_media_mode == "boot_only"
    assert am2.external_media_maturity == "artifact_generated"
    assert am2.external_media_authorization == "public_beta"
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
    assert bb.external_media_authorization == "public_beta"
    assert bb.external_media_write_allowed
    assert not bb.persistent_update_allowed

    aml = policy_for("am3-s21", rows)
    assert aml is not None
    assert aml.external_media_mode == "none"
    assert aml.external_media_maturity == "not_implemented"
    assert aml.external_media_authorization == "denied"
    assert not external_media_write_allowed("am3-s21", rows)


def test_s19k_persistent_update_is_a_guarded_lab_lane() -> None:
    rows = load_enablement_matrix()
    s19k = policy_for("am3-s19k", rows)
    assert s19k is not None
    assert s19k.update_mechanism == "host_rootfs_window"
    assert s19k.update_maturity == "experimental"
    assert s19k.install_authorization == "public_beta"
    assert s19k.recovery_maturity == "evidence_only"
    assert s19k.artifact_kind == "sysupgrade"
    assert s19k.artifact_maturity == "experimental"
    assert s19k.install_authorized
    assert s19k.persistent_update_allowed
    assert persistent_update_allowed("am3-s19k", rows)
    assert s19k.public_beta_install
    assert s19k.external_media_mode == "none"
    assert s19k.external_media_authorization == "denied"
    assert not external_media_write_allowed("am3-s19k", rows)


def test_cv1835_has_no_artifact_or_install_lane() -> None:
    rows = load_enablement_matrix()
    cv = policy_for("cv1835-s19jpro", rows)
    assert cv is not None
    assert cv.storage_topology == "redundant_slots"
    assert cv.update_mechanism == "cv1835_nvdata_overlay"
    assert cv.install_authorization == "public_beta"
    assert persistent_update_allowed("cv1835-s19jpro", rows)
    gated_cv = policy_for("cv1835-u3s19xph", rows)
    assert gated_cv is not None
    assert gated_cv.artifact_kind == "none"
    assert gated_cv.artifact_maturity == "not_implemented"
    assert gated_cv.update_maturity == "not_implemented"
    assert gated_cv.install_authorization == "denied"
    assert not gated_cv.external_media_write_allowed
    assert not gated_cv.installable_artifact
    assert not persistent_update_allowed("cv1835-u3s19xph", rows)
    assert not persistent_update_allowed("cv1835-future", rows)


@pytest.mark.parametrize("target", ["am2-s19", "am2-t19"])
def test_s19_t19_lab_media_keeps_persistent_install_lane_closed(target: str) -> None:
    rows = load_enablement_matrix()
    policy = policy_for(target, rows)
    assert policy is not None
    assert policy.update_mechanism == "zynq_ubi_fw_setenv"
    assert policy.update_maturity == "experimental"
    assert policy.install_authorization == "public_beta"
    assert policy.artifact_kind == "sysupgrade"
    assert policy.artifact_maturity == "experimental"
    assert policy.installable_artifact
    assert persistent_update_allowed(target, rows)
    assert policy.external_media_mode == "boot_only"
    assert policy.external_media_maturity == "artifact_generated"
    assert policy.external_media_authorization == "public_beta"
    assert policy.external_media_write_allowed
    assert policy.public_beta_install
    # Uncaptured Zynq siblings stay closed.
    gated = policy_for("am2-s19i", rows)
    assert gated is not None
    assert gated.install_authorization == "denied"
    assert not persistent_update_allowed("am2-s19i", rows)


@pytest.mark.parametrize("target", ["am3-s19xp", "am3-s19jxp"])
def test_x19xp_amlogic_package_artifacts_grant_no_writer_authority(target: str) -> None:
    rows = load_enablement_matrix()
    policy = policy_for(target, rows)
    assert policy is not None
    assert policy.storage_topology == "single_slot"
    assert policy.update_mechanism == "host_rootfs_window"
    assert policy.update_maturity == "experimental"
    assert policy.install_authorization == "public_beta"
    assert policy.artifact_kind == "sysupgrade"
    assert policy.artifact_maturity == "experimental"
    assert policy.installable_artifact
    assert policy.install_authorized
    assert policy.persistent_update_allowed
    assert not policy.external_media_write_allowed
    # Untraced-GPIO437 Amlogic variants remain fail-closed.
    for gated_target in ("amlogic-s21plus", "amlogic-s21imm"):
        gated = policy_for(gated_target, rows)
        assert gated is not None
        assert gated.install_authorization == "denied"
        assert not gated.persistent_update_allowed
        assert not gated.external_media_write_allowed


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
    gated = next(row for row in data["targets"] if row["board_target"] == "cv1835-u3s19xph")
    gated["update_mechanism"] = "none"
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    row = policy_for("cv1835-u3s19xph", load_enablement_matrix(path))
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
