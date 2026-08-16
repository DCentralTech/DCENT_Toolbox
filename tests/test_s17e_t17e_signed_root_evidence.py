# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import dcent_toolbox.core.s17e_t17e_signed_root_evidence as evidence_module
from dcent_toolbox.core.s17e_t17e_signed_root_evidence import (
    REJECTED_MISFILED_CGMINER_SHA256,
    SIGNED_CGMINER_SHA256,
    S17E_T17E_PROFILES,
    S17eT17eSignedRootEvidenceError,
    build_s17e_t17e_signed_root_evidence,
    render_s17e_t17e_signed_root_evidence,
)


def _canonical_artifact(profile):
    members = [
        {"path": name, "size_bytes": pin[0], "sha256": pin[1]}
        for name, pin in evidence_module._SHARED_NESTED_PINS.items()
    ]
    members.append(
        {
            "path": "uramdisk.image.gz",
            "size_bytes": profile.ramdisk_size_bytes,
            "sha256": profile.ramdisk_sha256,
        }
    )
    return {
        "path": profile.archive_filename,
        "identity_provenance": {
            "model_claim": profile.model_claim,
            "hardware_identity_authorized": False,
        },
        "outer": {
            "size_bytes": profile.outer_size_bytes,
            "sha256": profile.outer_sha256,
        },
        "nested": {
            "size_bytes": profile.nested_size_bytes,
            "sha256": profile.nested_sha256,
            "members": members,
        },
        "integrity": {
            "exact_profile": "verified",
            "outer_structure": "verified",
            "nested_structure": "verified",
            "payload_signature": "verified",
        },
        "signature": {
            "payload_signature_state": "verified",
            "signer_chain_state": "self-consistent-payload-contained-root",
            "production_trust_authorized": False,
        },
        "proof_scope": {
            "boarddesc_authority": False,
            "filesystem_mutation": False,
            "install_authority": False,
            "output_file_writer_provided": False,
            "payload_substitution_authority": False,
            "recovery_authority": False,
            "writer_semantics_authority": False,
        },
    }


def _fake_exact_paths(tmp_path):
    paths = tuple(tmp_path / profile.archive_filename for profile in S17E_T17E_PROFILES)
    for path in paths:
        path.write_bytes(b"canonical verifier is monkeypatched")
    return paths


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


def test_exact_profile_report_is_read_only_and_transport_denied(tmp_path, monkeypatch):
    paths = _fake_exact_paths(tmp_path)

    def fake_inspect(_path, canonical_profile):
        profile = next(
            item
            for item in S17E_T17E_PROFILES
            if item.archive_filename == canonical_profile.filename
        )
        return _canonical_artifact(profile)

    monkeypatch.setattr(evidence_module, "inspect_signed_tar", fake_inspect)
    report = build_s17e_t17e_signed_root_evidence(*paths)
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
        model["model_specific_observations"]["vendor_config_asic_type"]["value"]
        == "0x1396"
        for model in report["models"]
    )


def test_wrong_order_or_duplicate_archive_path_fails_before_parser(tmp_path, monkeypatch):
    paths = _fake_exact_paths(tmp_path)
    monkeypatch.setattr(
        evidence_module,
        "inspect_signed_tar",
        lambda *_args, **_kwargs: pytest.fail("hostile parser must not run"),
    )
    with pytest.raises(S17eT17eSignedRootEvidenceError, match="exact S17e then exact T17e"):
        build_s17e_t17e_signed_root_evidence(paths[1], paths[0])
    with pytest.raises(S17eT17eSignedRootEvidenceError, match="must be distinct"):
        build_s17e_t17e_signed_root_evidence(paths[0], paths[0])


def test_canonical_hash_or_authority_drift_fails_closed(tmp_path, monkeypatch):
    paths = _fake_exact_paths(tmp_path)

    def wrong_hash(_path, canonical_profile):
        profile = next(
            item
            for item in S17E_T17E_PROFILES
            if item.archive_filename == canonical_profile.filename
        )
        artifact = _canonical_artifact(profile)
        artifact["outer"]["sha256"] = "00" * 32
        return artifact

    monkeypatch.setattr(evidence_module, "inspect_signed_tar", wrong_hash)
    with pytest.raises(S17eT17eSignedRootEvidenceError, match="outer SHA-256 drift"):
        build_s17e_t17e_signed_root_evidence(*paths)

    def escaped_authority(_path, canonical_profile):
        profile = next(
            item
            for item in S17E_T17E_PROFILES
            if item.archive_filename == canonical_profile.filename
        )
        artifact = _canonical_artifact(profile)
        artifact["proof_scope"]["install_authority"] = True
        return artifact

    monkeypatch.setattr(evidence_module, "inspect_signed_tar", escaped_authority)
    with pytest.raises(S17eT17eSignedRootEvidenceError, match="install_authority escaped"):
        build_s17e_t17e_signed_root_evidence(*paths)


_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_ROOT = _REPO_ROOT / "Latest Bitmain FW"
_HELD_PATHS = tuple(_HELD_ROOT / profile.archive_filename for profile in S17E_T17E_PROFILES)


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
