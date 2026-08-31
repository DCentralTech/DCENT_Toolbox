# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import dcent_toolbox.core.held_bitmain_signed_tar_corpus_manifest as held_module
import dcent_toolbox.core.s17e_t17e_signed_root_evidence as evidence_module
from dcent_toolbox.core.s17e_t17e_signed_root_evidence import (
    REJECTED_MISFILED_CGMINER_SHA256,
    SIGNED_CGMINER_SHA256,
    S17E_T17E_PROFILES,
    S17eT17eSignedRootEvidenceError,
    build_s17e_t17e_signed_root_evidence,
    render_s17e_t17e_signed_root_evidence,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_ROOT = _REPO_ROOT / "Latest Bitmain FW"
_HELD_PATHS = tuple(_HELD_ROOT / profile.archive_filename for profile in S17E_T17E_PROFILES)


def test_profiles_pin_distinct_models_and_reject_misfiled_cgminer():
    assert [profile.board_target for profile in S17E_T17E_PROFILES] == [
        "am2-s17e",
        "am2-t17e",
    ]
    assert len({profile.outer_sha256 for profile in S17E_T17E_PROFILES}) == 2
    assert len({profile.bmminer_sha256 for profile in S17E_T17E_PROFILES}) == 2
    assert SIGNED_CGMINER_SHA256 == (
        "68df4a7e393f467a645a4e50a3cf79fa1cf2a04b5c7f00c0576dc564a9199276"
    )
    assert REJECTED_MISFILED_CGMINER_SHA256 == (
        "9283110862c74a7546923915be3a3d639768b56bf769577a47908df704887b8b"
    )
    assert SIGNED_CGMINER_SHA256 != REJECTED_MISFILED_CGMINER_SHA256


@pytest.mark.skipif(
    not all(path.is_file() for path in _HELD_PATHS),
    reason="exact operator-held S17e/T17e signed archives not present",
)
def test_exact_profile_report_is_read_only_and_transport_denied():
    report = build_s17e_t17e_signed_root_evidence(*_HELD_PATHS)
    assert report["kind"] == "s17e_t17e_exact_signed_root_read_only_evidence"
    assert report["disposition"] == {
        "host_read_only_evidence_usable": True,
        "lifecycle": "package_only_denied",
        "management_composition_authorized": False,
        "stock_first_install_authorized": False,
        "toolbox_route_authorized": False,
        "transport_composition_authorized": False,
    }
    assert report["proof_scope"] == {
        "boarddesc_authority": False,
        "classification": "offline-held-artifact-evidence-only",
        "device_contact": "none",
        "filesystem_mutation": False,
        "install_authority": False,
        "network_contact": "none",
        "output_file_writer_provided": False,
        "recovery_authority": False,
        "runtime_dispatch_authority": False,
        "transport_authority": False,
        "writer_semantics_authority": False,
    }
    assert report["rejected_provenance"]["s17e_t17e_wire_authority"] is False
    assert all(
        model["model_specific_observations"]["vendor_config_asic_type"]["value"] == "0x1396"
        for model in report["models"]
    )


def test_wrong_order_or_duplicate_archive_path_fails_before_parser(tmp_path, monkeypatch):
    paths = tuple(tmp_path / profile.archive_filename for profile in S17E_T17E_PROFILES)
    monkeypatch.setattr(
        evidence_module,
        "inspect_signed_tar",
        lambda *_args, **_kwargs: pytest.fail("hostile parser must not run"),
    )
    with pytest.raises(S17eT17eSignedRootEvidenceError, match="exact S17e then exact T17e"):
        build_s17e_t17e_signed_root_evidence(paths[1], paths[0])
    with pytest.raises(S17eT17eSignedRootEvidenceError, match="must be distinct"):
        build_s17e_t17e_signed_root_evidence(paths[0], paths[0])


@pytest.mark.skipif(
    not all(path.is_file() for path in _HELD_PATHS),
    reason="exact operator-held S17e/T17e signed archives not present",
)
def test_public_profile_import_global_and_builtin_shadow_cannot_forge(monkeypatch):
    baseline = render_s17e_t17e_signed_root_evidence(*_HELD_PATHS)
    public_profile = S17E_T17E_PROFILES[0]
    original_outer_sha = public_profile.outer_sha256
    try:
        object.__setattr__(public_profile, "outer_sha256", "00" * 32)
        monkeypatch.setattr(evidence_module, "S17E_T17E_PROFILES", ())
        monkeypatch.setattr(
            evidence_module,
            "_SHARED_NESTED_PINS",
            {"forged": (1, "00" * 32)},
        )
        monkeypatch.setattr(evidence_module, "SCHEMA_VERSION", 999)
        monkeypatch.setattr(evidence_module, "SIGNED_CGMINER_SHA256", "11" * 32)
        monkeypatch.setattr(evidence_module, "REJECTED_MISFILED_CGMINER_SHA256", "11" * 32)
        monkeypatch.setattr(
            evidence_module,
            "inspect_signed_tar",
            lambda *_args, **_kwargs: {"forged": True},
        )
        monkeypatch.setattr(held_module, "HELD_PROFILES", {})
        for name in ("Path", "tuple", "zip", "sorted", "dict", "str", "len"):
            monkeypatch.setattr(
                evidence_module, name, lambda *_args, **_kwargs: None, raising=False
            )
        assert render_s17e_t17e_signed_root_evidence(*_HELD_PATHS) == baseline
    finally:
        object.__setattr__(public_profile, "outer_sha256", original_outer_sha)


@pytest.mark.skipif(
    not all(path.is_file() for path in _HELD_PATHS),
    reason="exact operator-held S17e/T17e signed archives not present",
)
def test_returned_nested_mutation_never_poisons_fresh_canonical_report():
    first = build_s17e_t17e_signed_root_evidence(*_HELD_PATHS)
    first["models"][0]["archive"]["outer_sha256"] = "00" * 32
    first["models"][0]["model_specific_observations"]["vendor_config_asic_type"]["value"] = "forged"
    first["proof_scope"]["install_authority"] = True
    first["unresolved_runtime_datums"].clear()
    second = build_s17e_t17e_signed_root_evidence(*_HELD_PATHS)
    assert second is not first
    assert second["models"] is not first["models"]
    assert second["models"][0]["archive"]["outer_sha256"] == (
        "e8a42d0297557ab0c6e8a1035fa6d0b5134ce4266abe0e02e2bf5a215e55591f"
    )
    assert (
        second["models"][0]["model_specific_observations"]["vendor_config_asic_type"]["value"]
        == "0x1396"
    )
    assert second["proof_scope"]["install_authority"] is False
    assert second["unresolved_runtime_datums"]


@pytest.mark.skipif(
    not all(path.is_file() for path in _HELD_PATHS),
    reason="exact operator-held S17e/T17e signed archives not present",
)
def test_exact_archive_byte_drift_fails_closed(tmp_path):
    mutated = tmp_path / S17E_T17E_PROFILES[0].archive_filename
    image = _HELD_PATHS[0].read_bytes()
    mutated.write_bytes(bytes((image[0] ^ 1,)) + image[1:])
    with pytest.raises(S17eT17eSignedRootEvidenceError, match="size/SHA-256 drift"):
        build_s17e_t17e_signed_root_evidence(mutated, _HELD_PATHS[1])


@pytest.mark.skipif(
    not all(path.is_file() for path in _HELD_PATHS),
    reason="exact operator-held S17e/T17e signed archives not present",
)
def test_exact_held_roots_render_deterministically_and_never_admit_transport():
    first = render_s17e_t17e_signed_root_evidence(*_HELD_PATHS)
    second = render_s17e_t17e_signed_root_evidence(*_HELD_PATHS)
    assert first == second
    assert len(first.encode("ascii")) == 6_461
    assert hashlib.sha256(first.encode("ascii")).hexdigest() == (
        "2c24c6f4138e9e0c935e8f29b08803d0aa7e905e37ddea989fba522045e62390"
    )
    report = json.loads(first)
    assert report["proof_scope"]["transport_authority"] is False
    assert report["proof_scope"]["install_authority"] is False
    assert report["disposition"]["lifecycle"] == "package_only_denied"
    assert report["rejected_provenance"]["sha256"] == REJECTED_MISFILED_CGMINER_SHA256
