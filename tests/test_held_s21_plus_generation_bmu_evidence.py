# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from dcent_toolbox.bmu import city_hash64
from dcent_toolbox.core.held_s21_plus_generation_bmu_evidence import (
    S21_PLUS_GENERATION_PROFILES,
    S21_PRO_SHARED_HEADER_MINER_TYPE_HASH,
    S21_PRO_SUBTYPE_REFERENCE,
    HeldS21PlusGenerationEvidenceError,
    build_held_s21_plus_generation_evidence,
    render_held_s21_plus_generation_evidence,
)


def test_profile_pins_prove_subtype_hash_is_not_marketing_identity():
    assert len(S21_PLUS_GENERATION_PROFILES) == 3
    assert len({pin.relative_path for pin in S21_PLUS_GENERATION_PROFILES}) == 3
    assert len({pin.sha256 for pin in S21_PLUS_GENERATION_PROFILES}) == 3
    assert all(
        pin.size_bytes > pin.component_size_bytes > 0 for pin in S21_PLUS_GENERATION_PROFILES
    )
    assert all(len(pin.sha256) == 64 for pin in S21_PLUS_GENERATION_PROFILES)
    assert all(len(pin.component_sha256) == 64 for pin in S21_PLUS_GENERATION_PROFILES)

    s21_plus = S21_PLUS_GENERATION_PROFILES[0]
    assert s21_plus.marketing_model_label == "Antminer S21+"
    assert s21_plus.header_miner_type_hash == S21_PRO_SHARED_HEADER_MINER_TYPE_HASH
    assert S21_PRO_SUBTYPE_REFERENCE.header_miner_type_hash == (
        S21_PRO_SHARED_HEADER_MINER_TYPE_HASH
    )
    assert s21_plus.marketing_model_label != S21_PRO_SUBTYPE_REFERENCE.marketing_model_label
    assert city_hash64(s21_plus.marketing_model_label.encode()) != (s21_plus.header_miner_type_hash)
    assert city_hash64(S21_PRO_SUBTYPE_REFERENCE.marketing_model_label.encode()) != (
        S21_PRO_SUBTYPE_REFERENCE.header_miner_type_hash
    )


def test_missing_held_corpus_fails_closed(tmp_path):
    with pytest.raises(
        HeldS21PlusGenerationEvidenceError,
        match="canonical held-BMU manifest failed",
    ):
        build_held_s21_plus_generation_evidence(tmp_path)


_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_CORPUS = _REPO_ROOT / "Latest Bitmain FW"


@pytest.mark.skipif(not _HELD_CORPUS.is_dir(), reason="operator-held BMU corpus not present")
def test_exact_held_s21_plus_generation_profiles_are_bounded_and_unauthorized():
    rendered = render_held_s21_plus_generation_evidence(_HELD_CORPUS)
    assert len(rendered.encode("ascii")) == 8_063
    assert hashlib.sha256(rendered.encode("ascii")).hexdigest() == (
        "0e7504679da969ca5fe3551376a23828d864283a7fcd50b3784bdc222a283fac"
    )
    evidence = json.loads(rendered)
    assert evidence["kind"] == "held_s21_plus_generation_single_bmu_evidence"
    assert evidence["source_root_label"] == "Latest Bitmain FW"
    assert evidence["proof_scope"] == {
        "classification": "offline-held-artifact-evidence-only",
        "device_contact": "none",
        "filesystem_mutation": False,
        "install_authority": False,
        "marketing_identity_authority": False,
        "network_contact": "none",
        "output_file_writer_provided": False,
        "payload_substitution_authority": False,
        "recovery_authority": False,
        "runtime_dispatch_authority": False,
    }

    profiles = {item["profile_id"]: item for item in evidence["profiles"]}
    assert set(profiles) == {
        "held-fr-s21-plus",
        "held-fr-s21-plus-plus",
        "held-fr-s21-pro-plus",
    }
    expected_outer = {
        "held-fr-s21-plus": (
            16_376_832,
            "d2a511bacb9ae8817706bd4ce9a2298b084f9d82b29495288e28b03cfa95a548",
        ),
        "held-fr-s21-plus-plus": (
            17_071_104,
            "c0ab12a69d15de5cc4f1743d6aca946806f0a209e88ca660954e0440d02abfeb",
        ),
        "held-fr-s21-pro-plus": (
            16_806_912,
            "8a524711e24bccca82166d5c064a182f84cdd9a3976b5693a660ce0aa9c9c168",
        ),
    }
    for profile_id, profile in profiles.items():
        size_bytes, sha256 = expected_outer[profile_id]
        assert profile["outer"]["size_bytes"] == size_bytes
        assert profile["outer"]["sha256"] == sha256
        assert profile["outer"]["format"] == "single_bmu"
        assert profile["marketing_model_label"]["provenance"] == "held-filename-only"
        assert profile["marketing_model_label"]["authenticated_by_header_hash"] is False
        assert profile["marketing_model_label"]["identity_authorized"] is False
        assert profile["canonical_verifier"] == {
            "all_component_signatures_verified": True,
            "marketing_hash_match": False,
            "master_signature_verified": True,
            "miner_pem_root_authenticated": False,
            "with_marketing_gate": "FAIL_MINER_TYPE",
            "without_marketing_gate": "FAIL_SINGLE_BMU",
        }
        assert profile["signature_integrity"]["structural_status"] == "verified"
        assert profile["signature_integrity"]["root_chain_status"] == "failed"
        assert profile["component"]["type_id"] == 9
        assert profile["component"]["payload_scope"] == "opaque_datafile"
        assert profile["component"]["signature_verified_by_embedded_miner_key"] is True
        assert profile["component"]["decryption_claim"] == "none"
        assert profile["install_authority"] is False
        assert profile["recovery_authority"] is False
        assert profile["payload_substitution_authority"] is False
        assert profile["marketing_identity_authority"] is False
        assert profile["runtime_dispatch_authority"] is False

    proof = evidence["s21_plus_s21_pro_subtype_proof"]
    assert proof["s21_plus_header_miner_type_hash"] == "0xd8154e422cf62711"
    assert proof["s21_pro_header_miner_type_hash"] == "0xd8154e422cf62711"
    assert proof["hashes_equal"] is True
    assert proof["marketing_models_distinct"] is True
    assert proof["marketing_identity_authorized"] is False
    assert proof["runtime_dispatch_authorized"] is False

    reference = evidence["s21_pro_subtype_reference"]
    assert reference["path"] == "FR-1.115(260709-S21-Pro).bmu"
    assert reference["outer"] == {
        "format": "single_bmu",
        "sha256": "cd5e09b883b857513910e9d3e7826cb3df12a825a487f6b92d9e975f207f8d6b",
        "size_bytes": 16_808_960,
    }
    assert reference["canonical_verifier"]["with_marketing_gate"] == "FAIL_MINER_TYPE"
