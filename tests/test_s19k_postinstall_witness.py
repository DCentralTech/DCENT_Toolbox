# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import s19k_postinstall_witness as witness


NOW = "2026-08-29T22:00:00Z"
SCOPE_EXPIRES = "2026-08-29T23:00:00Z"


def _canonical(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


def _raw_public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _sha(char: str) -> str:
    return char * 64


class Fixture:
    def __init__(
        self,
        *,
        unit_sha: str = _sha("3"),
        capsule_sha: str = _sha("1"),
        preinstall_sha: str = _sha("4"),
        expected_host: bool = False,
        release_key: Optional[Ed25519PrivateKey] = None,
        witness_key: Optional[Ed25519PrivateKey] = None,
    ) -> None:
        self.release_key = release_key or Ed25519PrivateKey.generate()
        self.witness_key = witness_key or Ed25519PrivateKey.generate()
        self.client_key = Ed25519PrivateKey.generate()
        self.first_boot_host_key = Ed25519PrivateKey.generate()
        self.scope_bytes = witness.build_witness_scope(
            capsule_sha256=capsule_sha,
            rootfs_sha256=_sha("2"),
            unit_identity_sha256=unit_sha,
            preinstall_host_key_sha256=preinstall_sha,
            install_scope_id=_sha("5"),
            install_request_sha256=_sha("6"),
            witness_public_key_hex=_raw_public(self.witness_key).hex(),
            authorized_client_public_key_hex=_raw_public(self.client_key).hex(),
            authorized_utc=NOW,
            expires_utc=SCOPE_EXPIRES,
            expected_first_boot_host_key_public_hex=(
                _raw_public(self.first_boot_host_key).hex() if expected_host else None
            ),
        )
        self.scope_signature = self.release_key.sign(self.scope_bytes)
        self.admission = witness.admit_witness_scope(
            self.scope_bytes,
            self.scope_signature,
            now_utc=NOW,
            expected_release_public_key_hex=_raw_public(self.release_key).hex(),
            allow_nonproduction_test_key=True,
        )

    def issue(self, state_dir: Path, *, ttl: int = 300) -> witness.WitnessChallenge:
        return witness.issue_witness_challenge(
            self.admission,
            state_dir,
            observer_id="desk-observer-1",
            now_utc=NOW,
            ttl_seconds=ttl,
            nonce_hex="ab" * 32,
        )

    def response(self, challenge: witness.WitnessChallenge) -> tuple[bytes, bytes]:
        payload = witness.build_witness_response_payload(
            challenge.raw,
            first_boot_host_key_public_hex=_raw_public(self.first_boot_host_key).hex(),
            boot_id_sha256=_sha("7"),
            stage1_install_receipt_sha256=_sha("8"),
        )
        return payload, self.witness_key.sign(payload)


def _verify(
    fixture: Fixture,
    challenge: witness.WitnessChallenge,
    state_dir: Path,
    *,
    response: Optional[bytes] = None,
    signature: Optional[bytes] = None,
    now: str = "2026-08-29T22:04:00Z",
) -> dict[str, object]:
    good_response, good_signature = fixture.response(challenge)
    return witness.verify_and_consume_witness_response(
        fixture.admission,
        challenge.path,
        response if response is not None else good_response,
        signature if signature is not None else good_signature,
        state_dir,
        now_utc=now,
    )


def _resign_changed_response(
    fixture: Fixture,
    response: bytes,
    key: str,
    value: object,
) -> tuple[bytes, bytes]:
    payload = json.loads(response)
    payload[key] = value
    raw = _canonical(payload)
    return raw, fixture.witness_key.sign(raw)


def test_contract_is_candidate_only_and_grants_nothing() -> None:
    contract = witness.postinstall_witness_contract()
    assert contract["candidate_implemented"] is True
    assert contract["production_approved"] is False
    assert contract["production_execution_ready"] is False
    assert contract["target_provisioner_implemented"] is False
    assert contract["buildroot_firstboot_signer_integrated"] is False
    assert contract["host_custody_one_use_implemented"] is True
    assert contract["target_signer_one_use_implemented"] is False
    assert contract["target_known_answer_test_verified"] is False
    assert contract["no_tofu"] is True
    assert contract["authorizes_execution"] is False
    assert contract["authorizes_install"] is False
    assert contract["authorizes_mutation"] is False
    assert contract["authorizes_nand_write"] is False
    assert contract["authorizes_reboot"] is False
    assert contract["performs_reboot"] is False
    assert contract["contacts_target"] is False
    assert contract["contacts_network"] is False
    assert contract["initial_state"] == "blocked_until_independently_witnessed"


def test_scope_is_canonical_self_bound_and_never_carries_authority() -> None:
    fixture = Fixture()
    scope = json.loads(fixture.scope_bytes)
    unsigned = dict(scope)
    scope_id = unsigned.pop("scope_id")
    assert fixture.scope_bytes == _canonical(scope)
    assert scope_id == hashlib.sha256(_canonical(unsigned)).hexdigest()
    assert scope["release_private_key_loaded_by_toolbox"] is False
    assert scope["authorizes_install"] is False
    assert scope["authorizes_reboot"] is False
    assert scope["first_boot_host_key_mode"] == "signed-firstboot-binding"


def test_preprovisioned_exact_first_boot_host_key_mode_is_bound() -> None:
    fixture = Fixture(expected_host=True)
    scope = json.loads(fixture.scope_bytes)
    assert scope["first_boot_host_key_mode"] == "preprovisioned-exact"
    assert scope["expected_first_boot_host_key_public_hex"] == _raw_public(
        fixture.first_boot_host_key
    ).hex()


def test_nonproduction_release_key_requires_explicit_test_opt_in() -> None:
    fixture = Fixture()
    with pytest.raises(witness.S19kPostinstallWitnessError, match="non-production"):
        witness.admit_witness_scope(
            fixture.scope_bytes,
            fixture.scope_signature,
            now_utc=NOW,
            expected_release_public_key_hex=_raw_public(fixture.release_key).hex(),
        )
    assert fixture.admission.production_release_key_verified is False


def test_scope_self_certifying_imposter_signature_is_rejected() -> None:
    fixture = Fixture()
    imposter = Ed25519PrivateKey.generate()
    with pytest.raises(witness.S19kPostinstallWitnessError, match="untrusted"):
        witness.admit_witness_scope(
            fixture.scope_bytes,
            imposter.sign(fixture.scope_bytes),
            now_utc=NOW,
            expected_release_public_key_hex=_raw_public(fixture.release_key).hex(),
            allow_nonproduction_test_key=True,
        )


def test_scope_tamper_and_noncanonical_encoding_are_rejected() -> None:
    fixture = Fixture()
    scope = json.loads(fixture.scope_bytes)
    scope["capsule_sha256"] = _sha("9")
    tampered = _canonical(scope)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="scope_id"):
        witness.admit_witness_scope(
            tampered,
            fixture.release_key.sign(tampered),
            now_utc=NOW,
            expected_release_public_key_hex=_raw_public(fixture.release_key).hex(),
            allow_nonproduction_test_key=True,
        )
    pretty = json.dumps(json.loads(fixture.scope_bytes), indent=2).encode("ascii")
    with pytest.raises(witness.S19kPostinstallWitnessError, match="canonical"):
        witness.admit_witness_scope(
            pretty,
            fixture.release_key.sign(pretty),
            now_utc=NOW,
            expected_release_public_key_hex=_raw_public(fixture.release_key).hex(),
            allow_nonproduction_test_key=True,
        )


def test_scope_extra_key_and_oversized_lifetime_are_rejected() -> None:
    fixture = Fixture()
    scope = json.loads(fixture.scope_bytes)
    scope["extra"] = "smuggled"
    scope.pop("scope_id")
    scope["scope_id"] = hashlib.sha256(_canonical(scope)).hexdigest()
    raw = _canonical(scope)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="key set"):
        witness.admit_witness_scope(
            raw,
            fixture.release_key.sign(raw),
            now_utc=NOW,
            expected_release_public_key_hex=_raw_public(fixture.release_key).hex(),
            allow_nonproduction_test_key=True,
        )
    with pytest.raises(witness.S19kPostinstallWitnessError, match="24 hours"):
        witness.build_witness_scope(
            capsule_sha256=_sha("1"),
            rootfs_sha256=_sha("2"),
            unit_identity_sha256=_sha("3"),
            preinstall_host_key_sha256=_sha("4"),
            install_scope_id=_sha("5"),
            install_request_sha256=_sha("6"),
            witness_public_key_hex=_raw_public(fixture.witness_key).hex(),
            authorized_client_public_key_hex=_raw_public(fixture.client_key).hex(),
            authorized_utc=NOW,
            expires_utc="2026-08-31T22:00:00Z",
        )


@pytest.mark.parametrize(
    ("now", "message"),
    [
        ("2026-08-29T21:59:59Z", "not active"),
        ("2026-08-29T23:00:01Z", "expired"),
    ],
)
def test_scope_time_window_is_fail_closed(now: str, message: str) -> None:
    fixture = Fixture()
    with pytest.raises(witness.S19kPostinstallWitnessError, match=message):
        witness.admit_witness_scope(
            fixture.scope_bytes,
            fixture.scope_signature,
            now_utc=now,
            expected_release_public_key_hex=_raw_public(fixture.release_key).hex(),
            allow_nonproduction_test_key=True,
        )


def test_scope_rejects_key_role_reuse_and_zero_identities() -> None:
    key = Ed25519PrivateKey.generate()
    public = _raw_public(key).hex()
    with pytest.raises(witness.S19kPostinstallWitnessError, match="independent"):
        witness.build_witness_scope(
            capsule_sha256=_sha("1"),
            rootfs_sha256=_sha("2"),
            unit_identity_sha256=_sha("3"),
            preinstall_host_key_sha256=_sha("4"),
            install_scope_id=_sha("5"),
            install_request_sha256=_sha("6"),
            witness_public_key_hex=public,
            authorized_client_public_key_hex=public,
            authorized_utc=NOW,
            expires_utc=SCOPE_EXPIRES,
        )
    with pytest.raises(witness.S19kPostinstallWitnessError, match="all zero"):
        witness.build_witness_scope(
            capsule_sha256="0" * 64,
            rootfs_sha256=_sha("2"),
            unit_identity_sha256=_sha("3"),
            preinstall_host_key_sha256=_sha("4"),
            install_scope_id=_sha("5"),
            install_request_sha256=_sha("6"),
            witness_public_key_hex=_raw_public(Ed25519PrivateKey.generate()).hex(),
            authorized_client_public_key_hex=_raw_public(Ed25519PrivateKey.generate()).hex(),
            authorized_utc=NOW,
            expires_utc=SCOPE_EXPIRES,
        )


def test_scope_rejects_witness_key_reused_as_stock_host_identity() -> None:
    witness_key = Ed25519PrivateKey.generate()
    witness_public = _raw_public(witness_key)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="stock host key"):
        witness.build_witness_scope(
            capsule_sha256=_sha("1"),
            rootfs_sha256=_sha("2"),
            unit_identity_sha256=_sha("3"),
            preinstall_host_key_sha256=hashlib.sha256(witness_public).hexdigest(),
            install_scope_id=_sha("5"),
            install_request_sha256=_sha("6"),
            witness_public_key_hex=witness_public.hex(),
            authorized_client_public_key_hex=_raw_public(Ed25519PrivateKey.generate()).hex(),
            authorized_utc=NOW,
            expires_utc=SCOPE_EXPIRES,
        )


def test_challenge_is_canonical_bounded_and_non_authorizing(tmp_path: Path) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path, ttl=600)
    payload = json.loads(challenge.raw)
    assert challenge.raw == _canonical(payload)
    assert payload["authorizes_reboot"] is False
    assert payload["authorizes_mutation"] is False
    assert payload["nonce_hex"] == "ab" * 32
    assert payload["expires_utc"] == "2026-08-29T22:10:00Z"
    assert challenge.path.read_bytes() == challenge.raw


@pytest.mark.parametrize("ttl", [0, 601, True, 1.5])
def test_challenge_ttl_is_strict(tmp_path: Path, ttl: object) -> None:
    fixture = Fixture()
    with pytest.raises(witness.S19kPostinstallWitnessError, match="TTL"):
        witness.issue_witness_challenge(
            fixture.admission,
            tmp_path,
            observer_id="desk-observer-1",
            now_utc=NOW,
            ttl_seconds=ttl,  # type: ignore[arg-type]
            nonce_hex="ab" * 32,
        )


def test_challenge_cannot_outlive_scope(tmp_path: Path) -> None:
    fixture = Fixture()
    with pytest.raises(witness.S19kPostinstallWitnessError, match="outlive"):
        witness.issue_witness_challenge(
            fixture.admission,
            tmp_path,
            observer_id="desk-observer-1",
            now_utc="2026-08-29T22:59:30Z",
            ttl_seconds=60,
            nonce_hex="ab" * 32,
        )


def test_fake_admission_cannot_issue_challenge(tmp_path: Path) -> None:
    fixture = Fixture()
    forged = replace(fixture.admission, _seal=object())
    with pytest.raises(witness.S19kPostinstallWitnessError, match="verifier-sealed"):
        witness.issue_witness_challenge(
            forged,
            tmp_path,
            observer_id="desk-observer-1",
            now_utc=NOW,
        )


def test_witness_key_and_challenge_are_one_use(tmp_path: Path) -> None:
    fixture = Fixture()
    first = fixture.issue(tmp_path)
    claim_files = list(tmp_path.glob("witness-key-*.claim.json"))
    assert len(claim_files) == 1
    original_claim = claim_files[0].read_bytes()
    with pytest.raises(witness.S19kPostinstallWitnessError, match="already exists"):
        fixture.issue(tmp_path)
    assert claim_files[0].read_bytes() == original_claim
    assert first.path.read_bytes() == first.raw


def test_same_witness_key_cannot_be_reused_for_another_unit(tmp_path: Path) -> None:
    shared_witness = Ed25519PrivateKey.generate()
    first = Fixture(unit_sha=_sha("3"), witness_key=shared_witness)
    second = Fixture(unit_sha=_sha("9"), witness_key=shared_witness)
    first.issue(tmp_path)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="witness-key claim"):
        second.issue(tmp_path)


def test_symlink_state_directory_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks unavailable")
    fixture = Fixture()
    with pytest.raises(witness.S19kPostinstallWitnessError, match="indirect"):
        fixture.issue(link)


def test_valid_signed_response_binds_first_boot_key_without_tofu(tmp_path: Path) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path)
    receipt = _verify(fixture, challenge, tmp_path)
    first_boot_public = _raw_public(fixture.first_boot_host_key)
    assert receipt["classification"] == "test-key-witness-verified-nonproduction"
    assert receipt["first_boot_host_key_public_hex"] == first_boot_public.hex()
    assert receipt["first_boot_host_key_sha256"] == hashlib.sha256(first_boot_public).hexdigest()
    assert receipt["independent_postinstall_witness_verified"] is True
    assert receipt["first_boot_ssh_host_key_admitted_without_tofu"] is True
    assert receipt["challenge_consumed"] is True
    assert receipt["witness_key_one_use_claimed"] is True
    assert receipt["release_ready"] is False
    assert receipt["production_install_complete"] is False
    assert receipt["install_authority_granted"] is False
    assert receipt["mutation_authority_granted"] is False
    assert receipt["nand_write_authorized"] is False
    assert receipt["reboot_authority_granted"] is False
    assert receipt["reboot_performed"] is False
    assert receipt["live_hardware_contacted_by_verifier"] is False
    assert receipt["network_contacted_by_verifier"] is False
    unsigned = dict(receipt)
    verification_id = unsigned.pop("verification_id")
    assert verification_id == hashlib.sha256(_canonical(unsigned)).hexdigest()
    sealed = tmp_path / f"witness-{challenge.challenge_id}.receipt.json"
    assert sealed.read_bytes() == _canonical(receipt)


def test_invalid_signature_does_not_consume_challenge(tmp_path: Path) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path)
    response, _ = fixture.response(challenge)
    bad_signature = Ed25519PrivateKey.generate().sign(response)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="untrusted"):
        _verify(
            fixture,
            challenge,
            tmp_path,
            response=response,
            signature=bad_signature,
        )
    assert not list(tmp_path.glob("consume-*.claim.json"))
    assert _verify(fixture, challenge, tmp_path)["witness_signature_verified"] is True


def test_duplicate_response_is_refused_without_replacing_receipt(tmp_path: Path) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path)
    _verify(fixture, challenge, tmp_path)
    receipt_path = tmp_path / f"witness-{challenge.challenge_id}.receipt.json"
    original = receipt_path.read_bytes()
    with pytest.raises(witness.S19kPostinstallWitnessError, match="already exists"):
        _verify(fixture, challenge, tmp_path)
    assert receipt_path.read_bytes() == original


def test_expired_challenge_does_not_consume(tmp_path: Path) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path, ttl=60)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="expired"):
        _verify(fixture, challenge, tmp_path, now="2026-08-29T22:01:01Z")
    assert not list(tmp_path.glob("consume-*.claim.json"))


@pytest.mark.parametrize(
    ("field", "replacement", "message"),
    [
        ("capsule_sha256", _sha("9"), "capsule_sha256"),
        ("rootfs_sha256", _sha("9"), "rootfs_sha256"),
        ("unit_identity_sha256", _sha("9"), "unit_identity_sha256"),
        ("preinstall_host_key_sha256", _sha("9"), "preinstall_host_key_sha256"),
        ("challenge_nonce_hex", "cd" * 32, "challenge_nonce_hex"),
        ("authorized_client_public_key_hex", "ef" * 32, "authorized_client"),
    ],
)
def test_signed_cross_scope_substitution_is_rejected(
    tmp_path: Path,
    field: str,
    replacement: str,
    message: str,
) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path)
    response, _ = fixture.response(challenge)
    changed, signature = _resign_changed_response(fixture, response, field, replacement)
    with pytest.raises(witness.S19kPostinstallWitnessError, match=message):
        _verify(
            fixture,
            challenge,
            tmp_path,
            response=changed,
            signature=signature,
        )
    assert not list(tmp_path.glob("consume-*.claim.json"))


def test_cross_unit_response_replay_is_rejected(tmp_path: Path) -> None:
    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    first_dir.mkdir()
    second_dir.mkdir()
    first = Fixture(unit_sha=_sha("3"))
    second = Fixture(unit_sha=_sha("9"))
    first_challenge = first.issue(first_dir)
    second_challenge = second.issue(second_dir)
    replay, replay_signature = first.response(first_challenge)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="challenge_id"):
        _verify(
            second,
            second_challenge,
            second_dir,
            response=replay,
            signature=replay_signature,
        )


def test_preprovisioned_first_boot_host_key_substitution_is_rejected(tmp_path: Path) -> None:
    fixture = Fixture(expected_host=True)
    challenge = fixture.issue(tmp_path)
    imposter_host = Ed25519PrivateKey.generate()
    response = witness.build_witness_response_payload(
        challenge.raw,
        first_boot_host_key_public_hex=_raw_public(imposter_host).hex(),
        boot_id_sha256=_sha("7"),
        stage1_install_receipt_sha256=_sha("8"),
    )
    signature = fixture.witness_key.sign(response)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="host key mismatches"):
        _verify(
            fixture,
            challenge,
            tmp_path,
            response=response,
            signature=signature,
        )


def test_stock_host_key_reuse_is_rejected_before_response_signing(tmp_path: Path) -> None:
    host = Ed25519PrivateKey.generate()
    host_public = _raw_public(host)
    fixture = Fixture(preinstall_sha=hashlib.sha256(host_public).hexdigest())
    challenge = fixture.issue(tmp_path)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="reuse"):
        witness.build_witness_response_payload(
            challenge.raw,
            first_boot_host_key_public_hex=host_public.hex(),
            boot_id_sha256=_sha("7"),
            stage1_install_receipt_sha256=_sha("8"),
        )


@pytest.mark.parametrize("role", ["witness", "client"])
def test_role_key_reuse_is_rejected_before_response_signing(
    tmp_path: Path, role: str
) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path)
    role_key = fixture.witness_key if role == "witness" else fixture.client_key
    with pytest.raises(witness.S19kPostinstallWitnessError, match="distinct"):
        witness.build_witness_response_payload(
            challenge.raw,
            first_boot_host_key_public_hex=_raw_public(role_key).hex(),
            boot_id_sha256=_sha("7"),
            stage1_install_receipt_sha256=_sha("8"),
        )


@pytest.mark.parametrize("role", ["witness", "client"])
def test_signed_response_reusing_role_key_is_rejected_by_verifier(
    tmp_path: Path, role: str
) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path)
    response, _ = fixture.response(challenge)
    role_key = fixture.witness_key if role == "witness" else fixture.client_key
    changed, signature = _resign_changed_response(
        fixture,
        response,
        "first_boot_host_key_public_hex",
        _raw_public(role_key).hex(),
    )
    with pytest.raises(witness.S19kPostinstallWitnessError, match="distinct"):
        _verify(
            fixture,
            challenge,
            tmp_path,
            response=changed,
            signature=signature,
        )
    assert not list(tmp_path.glob("consume-*.claim.json"))


@pytest.mark.parametrize(
    ("field", "replacement", "message"),
    [
        ("release_image_marker_observed", False, "marker"),
        ("ssh_gate_state", "locked-release-image", "preprovisioned keys"),
        ("postinstall_state", "generic-online", "first-boot state"),
        ("reboot_initiated_by_witness", True, "reboot"),
        ("mutation_performed_by_witness", True, "mutation"),
        ("observed_board_target", "am3-s21", "board target"),
    ],
)
def test_signed_response_cannot_overclaim_or_widen_state(
    tmp_path: Path,
    field: str,
    replacement: object,
    message: str,
) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path)
    response, _ = fixture.response(challenge)
    changed, signature = _resign_changed_response(fixture, response, field, replacement)
    with pytest.raises(witness.S19kPostinstallWitnessError, match=message):
        _verify(
            fixture,
            challenge,
            tmp_path,
            response=changed,
            signature=signature,
        )


def test_challenge_filename_substitution_is_rejected(tmp_path: Path) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path)
    # Path addition is intentionally avoided; preserve exact bytes under the
    # wrong name to test that filenames are part of the custody contract.
    renamed = tmp_path / f"challenge-{'0' * 64}.json"
    renamed.write_bytes(challenge.raw)
    response, signature = fixture.response(challenge)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="filename"):
        witness.verify_and_consume_witness_response(
            fixture.admission,
            renamed,
            response,
            signature,
            tmp_path,
            now_utc="2026-08-29T22:04:00Z",
        )


def test_key_claim_tamper_is_rejected(tmp_path: Path) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path)
    claim_path = next(tmp_path.glob("witness-key-*.claim.json"))
    claim = json.loads(claim_path.read_bytes())
    claim["unit_identity_sha256"] = _sha("9")
    claim_path.write_bytes(_canonical(claim))
    with pytest.raises(witness.S19kPostinstallWitnessError, match="scope join"):
        _verify(fixture, challenge, tmp_path)


def test_response_with_unknown_member_is_rejected_even_when_signed(tmp_path: Path) -> None:
    fixture = Fixture()
    challenge = fixture.issue(tmp_path)
    response, _ = fixture.response(challenge)
    payload = json.loads(response)
    payload["success"] = True
    changed = _canonical(payload)
    signature = fixture.witness_key.sign(changed)
    with pytest.raises(witness.S19kPostinstallWitnessError, match="key set"):
        _verify(
            fixture,
            challenge,
            tmp_path,
            response=changed,
            signature=signature,
        )


def test_random_challenge_nonces_are_distinct_across_fresh_scopes(tmp_path: Path) -> None:
    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    first_dir.mkdir()
    second_dir.mkdir()
    first = Fixture()
    second = Fixture()
    challenge_a = witness.issue_witness_challenge(
        first.admission,
        first_dir,
        observer_id="desk-observer-1",
        now_utc=NOW,
    )
    challenge_b = witness.issue_witness_challenge(
        second.admission,
        second_dir,
        observer_id="desk-observer-1",
        now_utc=NOW,
    )
    assert challenge_a.nonce_hex != challenge_b.nonce_hex
    assert len(challenge_a.nonce_hex) == 64


def test_no_network_process_or_reboot_primitive_is_present_in_source() -> None:
    source = Path(witness.__file__).read_text(encoding="utf-8")
    forbidden_imports = (
        "import socket",
        "import subprocess",
        "import paramiko",
        "import requests",
        "import httpx",
        "os.system(",
        "Popen(",
    )
    assert all(token not in source for token in forbidden_imports)
    assert "POSTINSTALL_WITNESS_PRODUCTION_APPROVED: Final = False" in source
