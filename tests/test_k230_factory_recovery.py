# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline adversarial tests for the purpose-separated recovery rail."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox import __version__ as toolbox_version
from dcent_toolbox.cli.commands import flash as flash_cmd
from dcent_toolbox.core import k230_factory_recovery as recovery
from dcent_toolbox.core.k230_factory_recovery import (
    K230FactoryRecoveryError,
    build_k230_factory_recovery_authorization,
    canonical_k230_factory_recovery_bytes,
    k230_factory_recovery_signature_message,
    verify_k230_factory_recovery_bundle,
)
from dcent_toolbox.core import k230_factory_recovery_consumption as consumption
from dcent_toolbox.core.kdimg import KdimgPartSpec, build_kdimg
from dcent_toolbox.core.k230_fingerprint import TRUSTED_READ_LBA_LOADER_SHA256


@pytest.fixture
def recovery_bundle(tmp_path: Path, monkeypatch):
    image = build_kdimg(
        [
            KdimgPartSpec(
                slot.name,
                bytes([index + 1]) * (index + 1),
                slot.offset,
                slot.size,
                erase_size=slot.erase_size,
            )
            for index, slot in enumerate(recovery.NANO3_FACTORY_RECOVERY_SLOTS)
        ],
        image_info="stock Nano 3 restore",
        chip_info="k230",
        board_info="nano3",
    )
    artifact = tmp_path / "operator-stock-restore.kdimg"
    artifact.write_bytes(image.data)
    artifact_sha256 = hashlib.sha256(image.data).hexdigest()
    monkeypatch.setattr(
        recovery, "NANO3_FACTORY_RECOVERY_ARTIFACT_SHA256", artifact_sha256
    )
    monkeypatch.setattr(
        recovery, "NANO3_FACTORY_RECOVERY_ARTIFACT_SIZE", len(image.data)
    )

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.setattr(
        recovery, "K230_FACTORY_RECOVERY_PUBLIC_KEY_HEX", public_key.hex()
    )
    operator_private_key = Ed25519PrivateKey.generate()
    operator_public_key = operator_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.setattr(
        recovery,
        "K230_FACTORY_RECOVERY_OPERATOR_PUBLIC_KEY_HEX",
        operator_public_key.hex(),
    )
    monkeypatch.delenv("DCENT_FACTORY_RECOVERY_PUBKEY_HEX", raising=False)
    monkeypatch.delenv("DCENT_FACTORY_RECOVERY_PUBKEY_FILE", raising=False)
    monkeypatch.delenv(
        "DCENT_FACTORY_RECOVERY_OPERATOR_PUBKEY_HEX", raising=False
    )
    monkeypatch.delenv(
        "DCENT_FACTORY_RECOVERY_OPERATOR_PUBKEY_FILE", raising=False
    )

    (
        flasher_sha256,
        flasher_size_bytes,
        flasher_components,
    ) = flash_cmd._current_flasher_identity()
    now = int(time.time())
    manifest_bytes = build_k230_factory_recovery_authorization(
        authorization_id="nano3-recovery-test-0001",
        operation_nonce="a" * 64,
        issued_at_utc=now - 10,
        expires_at_utc=now + 1_200,
        unit_asset_id="nano3-unit-test-0001",
        hardware_revision="nano3-hw-test-r1",
        flasher_version=toolbox_version,
        flasher_sha256=flasher_sha256,
        flasher_size_bytes=flasher_size_bytes,
        flasher_components=flasher_components,
        loader_sha256=TRUSTED_READ_LBA_LOADER_SHA256,
        signer_key_id="ed25519-sha256:" + hashlib.sha256(public_key).hexdigest(),
    )
    bundle = tmp_path / "factory-recovery-authority"
    bundle.mkdir()
    manifest_path = bundle / recovery.K230_FACTORY_RECOVERY_MANIFEST_NAME
    signature_path = bundle / recovery.K230_FACTORY_RECOVERY_SIGNATURE_NAME
    manifest_path.write_bytes(manifest_bytes)
    signature_path.write_bytes(
        private_key.sign(k230_factory_recovery_signature_message(manifest_bytes))
    )
    operator_ack_bytes = recovery.build_k230_factory_recovery_operator_acknowledgement(
        manifest_bytes=manifest_bytes,
        operator_id="operator-test-0001",
        operator_signer_key_id=(
            "ed25519-sha256:" + hashlib.sha256(operator_public_key).hexdigest()
        ),
    )
    operator_ack_path = bundle / recovery.K230_FACTORY_RECOVERY_OPERATOR_ACK_NAME
    operator_signature_path = (
        bundle / recovery.K230_FACTORY_RECOVERY_OPERATOR_SIGNATURE_NAME
    )
    operator_ack_path.write_bytes(operator_ack_bytes)
    operator_signature_path.write_bytes(
        operator_private_key.sign(
            recovery.k230_factory_recovery_operator_signature_message(
                operator_ack_bytes
            )
        )
    )
    return {
        "artifact": artifact,
        "artifact_bytes": image.data,
        "bundle": bundle,
        "manifest": manifest_path,
        "signature": signature_path,
        "private_key": private_key,
        "public_key": public_key,
        "operator_private_key": operator_private_key,
        "operator_public_key": operator_public_key,
        "operator_ack": operator_ack_path,
        "operator_signature": operator_signature_path,
        "now": now,
        "flasher_sha256": flasher_sha256,
        "flasher_size": flasher_size_bytes,
        "flasher_components": flasher_components,
    }


def _verify(bundle: dict, **overrides):
    values = {
        "artifact_bytes": bundle["artifact_bytes"],
        "bundle_root": bundle["bundle"],
        "model": "nano3",
        "no_data_erase": True,
        "erase_data": False,
        "unit_asset_id": "nano3-unit-test-0001",
        "operator_id": "operator-test-0001",
        "expected_fingerprint_sha256": (
            recovery.NANO3_FACTORY_RECOVERY_FINGERPRINT_SHA256
        ),
        "flasher_version": toolbox_version,
        "flasher_sha256": bundle["flasher_sha256"],
        "flasher_size_bytes": bundle["flasher_size"],
        "flasher_components": bundle["flasher_components"],
        "loader_sha256": TRUSTED_READ_LBA_LOADER_SHA256,
        "verification_time_utc": bundle["now"],
    }
    values.update(overrides)
    return verify_k230_factory_recovery_bundle(**values)


def _resign(bundle: dict, mutate) -> None:
    manifest = json.loads(bundle["manifest"].read_text(encoding="ascii"))
    mutate(manifest)
    manifest_bytes = canonical_k230_factory_recovery_bytes(manifest)
    bundle["manifest"].write_bytes(manifest_bytes)
    bundle["signature"].write_bytes(
        bundle["private_key"].sign(
            k230_factory_recovery_signature_message(manifest_bytes)
        )
    )


def _args(bundle: dict, **overrides) -> argparse.Namespace:
    values = {
        "firmware": str(bundle["artifact"]),
        "k230": "nano3",
        "k230_probe_only": False,
        "k230_loader": None,
        "k230_factory_recovery_bundle": str(bundle["bundle"]),
        "k230_factory_recovery_unit_asset_id": "nano3-unit-test-0001",
        "k230_factory_recovery_operator_id": "operator-test-0001",
        "k230_factory_recovery_fingerprint_sha256": (
            recovery.NANO3_FACTORY_RECOVERY_FINGERPRINT_SHA256
        ),
        "erase_data": False,
        "no_data_erase": True,
        "yes": False,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def _last_row(capsys) -> dict:
    return json.loads(capsys.readouterr().out)["results"][0]


def test_valid_bundle_binds_exact_recovery_scope(recovery_bundle):
    result = _verify(recovery_bundle)

    assert result.signature_verified is True
    assert result.operator_authorization is True
    assert result.authorizes_factory_recovery is True
    assert result.authorizes_mutation_release is False
    assert result.operator_signature_verified is True
    assert result.operator_id == "operator-test-0001"
    assert result.artifact_sha256 == recovery.NANO3_FACTORY_RECOVERY_ARTIFACT_SHA256
    assert result.artifact_size_bytes == recovery.NANO3_FACTORY_RECOVERY_ARTIFACT_SIZE
    assert result.fingerprint_sha256 == recovery.NANO3_FACTORY_RECOVERY_FINGERPRINT_SHA256
    assert result.device_contact == "none"
    manifest = json.loads(recovery_bundle["manifest"].read_text(encoding="ascii"))
    assert manifest["authorization"]["recovery_rail_admission"] is True
    assert "operator_authorization" not in manifest["authorization"]


def test_cross_purpose_release_manifest_is_rejected_even_when_resigned(recovery_bundle):
    _resign(
        recovery_bundle,
        lambda manifest: manifest.__setitem__(
            "schema", "dcent.k230.release-manifest.v5"
        ),
    )
    with pytest.raises(K230FactoryRecoveryError, match="cross-purpose"):
        _verify(recovery_bundle)


def test_signature_without_recovery_domain_is_rejected(recovery_bundle):
    manifest_bytes = recovery_bundle["manifest"].read_bytes()
    recovery_bundle["signature"].write_bytes(
        recovery_bundle["private_key"].sign(manifest_bytes)
    )
    with pytest.raises(K230FactoryRecoveryError, match="signature is invalid"):
        _verify(recovery_bundle)


def test_expired_and_not_yet_valid_authorizations_are_rejected(recovery_bundle):
    with pytest.raises(K230FactoryRecoveryError, match="expired"):
        _verify(recovery_bundle, verification_time_utc=recovery_bundle["now"] + 1_300)
    with pytest.raises(K230FactoryRecoveryError, match="not yet valid"):
        _verify(recovery_bundle, verification_time_utc=recovery_bundle["now"] - 100)


def test_wrong_signer_and_key_identity_are_rejected(recovery_bundle):
    imposter = Ed25519PrivateKey.generate()
    recovery_bundle["signature"].write_bytes(
        imposter.sign(
            k230_factory_recovery_signature_message(
                recovery_bundle["manifest"].read_bytes()
            )
        )
    )
    with pytest.raises(K230FactoryRecoveryError, match="signature is invalid"):
        _verify(recovery_bundle)


def test_wrong_operator_signer_and_operator_identity_are_rejected(recovery_bundle):
    imposter = Ed25519PrivateKey.generate()
    recovery_bundle["operator_signature"].write_bytes(
        imposter.sign(
            recovery.k230_factory_recovery_operator_signature_message(
                recovery_bundle["operator_ack"].read_bytes()
            )
        )
    )
    with pytest.raises(K230FactoryRecoveryError, match="operator.*signature is invalid"):
        _verify(recovery_bundle)


def test_engineering_key_cannot_double_as_operator_authority(
    recovery_bundle, monkeypatch
):
    monkeypatch.setattr(
        recovery,
        "K230_FACTORY_RECOVERY_OPERATOR_PUBLIC_KEY_HEX",
        recovery_bundle["public_key"].hex(),
    )
    with pytest.raises(K230FactoryRecoveryError, match="must be distinct"):
        _verify(recovery_bundle)


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"model": "nano3s"}, "CLI model mismatch"),
        ({"unit_asset_id": "nano3-unit-test-0002"}, "exact unit mismatch"),
        ({"operator_id": "operator-test-0002"}, "operator acknowledgement binding"),
        ({"expected_fingerprint_sha256": "b" * 64}, "fingerprint mismatch"),
        ({"no_data_erase": False}, "requires explicit --no-data-erase"),
        ({"erase_data": True}, "requires explicit --no-data-erase"),
        ({"flasher_version": "0.0.0"}, "flasher/version mismatch"),
        ({"flasher_sha256": "c" * 64}, "flasher/version mismatch"),
        ({"loader_sha256": "d" * 64}, "flasher/version mismatch"),
    ],
)
def test_local_binding_mismatches_fail_closed(recovery_bundle, overrides, match):
    with pytest.raises(K230FactoryRecoveryError, match=match):
        _verify(recovery_bundle, **overrides)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda manifest: manifest["artifact"].__setitem__("sha256", "e" * 64),
        lambda manifest: manifest["geometry"]["slots"][0].__setitem__("offset", 1),
        lambda manifest: manifest["geometry"]["persistent_data_interval"].__setitem__(
            "offset", 0x06300000
        ),
        lambda manifest: manifest["data_policy"].__setitem__("erase_data", True),
        lambda manifest: manifest["scope"].__setitem__(
            "mutation_release_authorized", True
        ),
        lambda manifest: manifest["authorization"].__setitem__("one_shot", False),
        lambda manifest: manifest["flasher"]["components"][0].__setitem__(
            "runtime_code_sha256", "1" * 64
        ),
        lambda manifest: manifest["signature"].__setitem__(
            "key_id", "ed25519-sha256:" + "f" * 64
        ),
    ],
)
def test_resigned_wrong_artifact_geometry_policy_scope_and_identity_are_rejected(
    recovery_bundle, mutation
):
    _resign(recovery_bundle, mutation)
    with pytest.raises(K230FactoryRecoveryError):
        _verify(recovery_bundle)


def test_changed_artifact_bytes_are_rejected(recovery_bundle):
    changed = bytearray(recovery_bundle["artifact_bytes"])
    changed[-1] ^= 1
    with pytest.raises(K230FactoryRecoveryError, match="SHA-256 mismatch"):
        _verify(recovery_bundle, artifact_bytes=bytes(changed))


def test_unexpected_bundle_sibling_is_rejected_without_disclosing_path(
    recovery_bundle,
):
    sibling = recovery_bundle["bundle"] / "unexpected.txt"
    sibling.write_text("not admitted", encoding="ascii")
    with pytest.raises(K230FactoryRecoveryError) as raised:
        _verify(recovery_bundle)
    assert "no siblings" in str(raised.value)
    assert str(recovery_bundle["bundle"]) not in str(raised.value)


def test_environment_cannot_replace_recovery_trust_anchor(
    recovery_bundle, monkeypatch
):
    monkeypatch.setenv("DCENT_FACTORY_RECOVERY_PUBKEY_HEX", "00" * 32)
    with pytest.raises(K230FactoryRecoveryError, match="cannot replace"):
        _verify(recovery_bundle)


def test_reverification_rejects_clock_rollback(recovery_bundle):
    verified = _verify(recovery_bundle)
    with pytest.raises(K230FactoryRecoveryError, match="clock regressed"):
        recovery.reverify_k230_factory_recovery_authorization(
            verified,
            artifact_bytes=recovery_bundle["artifact_bytes"],
            model="nano3",
            no_data_erase=True,
            erase_data=False,
            unit_asset_id="nano3-unit-test-0001",
            operator_id="operator-test-0001",
            expected_fingerprint_sha256=(
                recovery.NANO3_FACTORY_RECOVERY_FINGERPRINT_SHA256
            ),
            verification_time_utc=verified.verification_time_utc - 1,
        )


def test_consumption_is_no_overwrite_and_replay_fails(recovery_bundle, tmp_path):
    result = _verify(recovery_bundle)
    ledger = tmp_path / "ledger"
    first = consumption.consume_k230_factory_recovery_once(
        operation_nonce=result.operation_nonce,
        authorization_manifest_sha256=result.manifest_sha256,
        artifact_sha256=result.artifact_sha256,
        unit_asset_id=result.unit_asset_id,
        fingerprint_sha256=result.fingerprint_sha256,
        ledger_root=ledger,
        consumed_at_utc=recovery_bundle["now"],
    )
    original = first.receipt_path.read_bytes()

    with pytest.raises(
        consumption.K230FactoryRecoveryConsumptionError,
        match="already consumed",
    ):
        consumption.consume_k230_factory_recovery_once(
            operation_nonce=result.operation_nonce,
            authorization_manifest_sha256="f" * 64,
            artifact_sha256=result.artifact_sha256,
            unit_asset_id=result.unit_asset_id,
            fingerprint_sha256=result.fingerprint_sha256,
            ledger_root=ledger,
            consumed_at_utc=recovery_bundle["now"] + 1,
        )
    assert first.receipt_path.read_bytes() == original


def test_consumption_rejects_symlink_ledger_root(recovery_bundle, tmp_path):
    result = _verify(recovery_bundle)
    real = tmp_path / "real-ledger"
    real.mkdir()
    alias = tmp_path / "aliased-ledger"
    try:
        alias.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("platform does not permit test symlink creation")
    with pytest.raises(
        consumption.K230FactoryRecoveryConsumptionError,
        match="not a regular directory",
    ):
        consumption.consume_k230_factory_recovery_once(
            operation_nonce=result.operation_nonce,
            authorization_manifest_sha256=result.manifest_sha256,
            artifact_sha256=result.artifact_sha256,
            unit_asset_id=result.unit_asset_id,
            fingerprint_sha256=result.fingerprint_sha256,
            ledger_root=alias,
            consumed_at_utc=recovery_bundle["now"],
        )


def test_signed_dry_run_is_local_only_and_does_not_consume(
    recovery_bundle, monkeypatch, capsys
):
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("dry-run contacted USB")),
    )
    monkeypatch.setattr(
        flash_cmd,
        "consume_k230_factory_recovery_once",
        lambda **_kwargs: (_ for _ in ()).throw(
            AssertionError("dry-run consumed authorization")
        ),
    )
    rc = flash_cmd._k230_factory_recovery(
        flash_cmd.Console(),
        _args(recovery_bundle),
        "nano3",
        fmt="json",
        dry_run=True,
    )
    row = _last_row(capsys)
    assert rc == 0
    assert row["operation"] == "k230_factory_recovery"
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_LOCAL_ARTIFACT_ONLY
    assert row["success"] is True
    assert "authorization not consumed" in row["detail"]
    assert "no device contacted" in row["detail"]
    assert str(recovery_bundle["artifact"].parent) not in json.dumps(row)


def test_unprovisioned_production_key_blocks_before_usb(
    recovery_bundle, monkeypatch, capsys
):
    monkeypatch.setattr(recovery, "K230_FACTORY_RECOVERY_PUBLIC_KEY_HEX", "")
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("key blocker contacted USB")),
    )
    rc = flash_cmd._k230_factory_recovery(
        flash_cmd.Console(),
        _args(recovery_bundle),
        "nano3",
        fmt="json",
        dry_run=True,
    )
    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "authority is not provisioned" in row["detail"]
    assert str(recovery_bundle["artifact"].parent) not in json.dumps(row)


def test_mixed_recovery_and_release_authority_is_rejected_before_usb(
    recovery_bundle, monkeypatch, capsys
):
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("mixed rail contacted USB")),
    )
    rc = flash_cmd._k230_factory_recovery(
        flash_cmd.Console(),
        _args(recovery_bundle, k230_release_manifest="release.json"),
        "nano3",
        fmt="json",
        dry_run=True,
    )
    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "mutually exclusive" in row["detail"]
    assert "--k230-release-manifest" in row["detail"]


def test_component_source_change_is_rejected_before_consumption_or_usb(
    recovery_bundle, monkeypatch, capsys
):
    loader = recovery_bundle["artifact"].parent / "loader.bin"
    loader.write_bytes(b"synthetic-loader")
    monkeypatch.setattr(flash_cmd, "load_trusted_read_lba_loader", lambda _path: b"L")
    changed = [dict(item) for item in recovery_bundle["flasher_components"]]
    changed[0]["source_sha256"] = "2" * 64
    monkeypatch.setattr(
        flash_cmd, "_collect_factory_recovery_components", lambda: tuple(changed)
    )
    monkeypatch.setattr(
        flash_cmd,
        "consume_k230_factory_recovery_once",
        lambda **_kwargs: (_ for _ in ()).throw(
            AssertionError("component drift consumed authorization")
        ),
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("component drift contacted USB")),
    )
    rc = flash_cmd._k230_factory_recovery(
        flash_cmd.Console(),
        _args(recovery_bundle, yes=True, k230_loader=str(loader)),
        "nano3",
        fmt="json",
        dry_run=False,
    )
    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "component identity changed after import" in row["detail"]


def test_replay_refusal_occurs_before_usb(recovery_bundle, monkeypatch, capsys):
    loader = recovery_bundle["artifact"].parent / "loader.bin"
    loader.write_bytes(b"synthetic-loader")
    monkeypatch.setattr(flash_cmd, "load_trusted_read_lba_loader", lambda _path: b"L")
    monkeypatch.setattr(
        flash_cmd, "_revalidate_factory_recovery_components_before_usb", lambda: None
    )
    monkeypatch.setattr(
        flash_cmd,
        "consume_k230_factory_recovery_once",
        lambda **_kwargs: (_ for _ in ()).throw(
            flash_cmd.K230FactoryRecoveryConsumptionError(
                "factory-recovery operation nonce was already consumed on this host"
            )
        ),
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("replay contacted USB")),
    )
    rc = flash_cmd._k230_factory_recovery(
        flash_cmd.Console(),
        _args(recovery_bundle, yes=True, k230_loader=str(loader)),
        "nano3",
        fmt="json",
        dry_run=False,
    )
    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "replay gate rejected before USB" in row["detail"]


def test_public_manifest_contains_no_paths_or_payload_bytes(recovery_bundle):
    manifest = recovery_bundle["manifest"].read_text(encoding="ascii")
    operator_ack = recovery_bundle["operator_ack"].read_text(encoding="ascii")
    assert str(recovery_bundle["artifact"].parent) not in manifest
    assert str(recovery_bundle["artifact"].parent) not in operator_ack
    assert '"path"' not in manifest
    assert '"path"' not in operator_ack
    assert '"payload"' not in manifest
    assert '"payload"' not in operator_ack
    assert recovery_bundle["artifact_bytes"].hex()[:64] not in manifest
    assert recovery_bundle["artifact_bytes"].hex()[:64] not in operator_ack
