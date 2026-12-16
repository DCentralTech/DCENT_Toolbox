# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CLI tests for the K230 flash path (``dcent flash --k230``).

Offline: dry-run / confirmation / rejection paths never touch a device; the
device paths monkeypatch the read-only or destructive open seam with a
KBurnMockDevice-backed transport. Pins the proof-ladder rows and the probe-only
safety boundary.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.cli import app as cli_app
from dcent_toolbox.cli.commands import flash as flash_cmd
from dcent_toolbox.core import k230_flasher as flasher_module
from dcent_toolbox.core import nano3_permit_consumption as permit_consumption_module
from dcent_toolbox.core.k230_fingerprint import K230FingerprintResult
from dcent_toolbox.core.kdimg import KdimgPartSpec, build_kdimg
from dcent_toolbox.transport.k230_kburn import (
    K230Kburn,
    K230UsbTopology,
    KBurnMockDevice,
)


_TEST_USB_TOPOLOGY = K230UsbTopology(bus=1, port_numbers=(2, 3))


@pytest.fixture(autouse=True)
def _accepted_release_sidecar(monkeypatch):
    """Keep legacy transport tests focused after the signed-release gate.

    The real sidecar, tamper, signature, model, donor, mutation, rollback,
    and before-USB refusal paths live in test_k230_release_manifest.py.
    """

    def accept_release(**kwargs):
        image_path = Path(kwargs["image_path"])
        image_bytes = image_path.read_bytes()
        return SimpleNamespace(
            manifest_sha256="b" * 64,
            image_sha256=hashlib.sha256(image_bytes).hexdigest(),
            donor_revision="test-donor",
            model_profile_revision="test-release-profile",
            fingerprint_profile_revision="test-fingerprint-profile",
            mutation_slots=("rootfs_ubi",),
            rollback_sha256=hashlib.sha256(image_bytes).hexdigest(),
            rollback_path=image_path.resolve(),
            rollback_size_bytes=len(image_bytes),
            proof_level="bench-stock-hashing-observed",
            release_phase="production",
            live_proof_id="nano3-live-proof.json",
            live_proof_sha256="a" * 64,
            live_proof_signature_sha256="b" * 64,
            live_proof_unit_asset_id="nano3-unit-test-0001",
            promotion_scope="exact-unit",
            predecessor_manifest_sha256="c" * 64,
            predecessor_deployment_permit_sha256="d" * 64,
            promotion_operation_nonce="e" * 64,
            execution_profile="k230-erase-set-then-write-set-r1",
            authorization_class="nano3-protected-coexistence",
            qualification_record_id="nano3-test-qualified-chain-1",
            qualification_record_sha256="e" * 64,
            safety_trust_anchor_id="ed25519-sha256:" + "f" * 64,
            safety_public_key_sha256="f" * 64,
            authorizes_device_contact=True,
        )

    monkeypatch.setattr(flash_cmd, "verify_k230_release_bundle", accept_release)


def _kdimg_file(tmp_path: Path) -> Path:
    parts = [
        KdimgPartSpec(
            name="boot_ubi",
            data=b"BOOT" * 512,
            nand_offset=0x00100000,
            part_size=0x00400000,
            erase_size=0x00400000,
        ),
        KdimgPartSpec(
            name="rootfs_ubi",
            data=b"ROOT" * 2048,
            nand_offset=0x00800000,
            part_size=0x04000000,
            erase_size=0x04000000,
        ),
    ]
    path = tmp_path / "DCENT_Nano3s.kdimg"
    path.write_bytes(build_kdimg(parts).data)
    return path


def _nano3_rootfs_kdimg_file(tmp_path: Path) -> Path:
    path = tmp_path / "DCENT_Nano3_rootfs.kdimg"
    path.write_bytes(
        build_kdimg(
            [
                KdimgPartSpec(
                    "rootfs_1",
                    b"A",
                    0x01400000,
                    0x01800000,
                    erase_size=0x00020000,
                ),
                KdimgPartSpec(
                    "rootfs_2",
                    b"B",
                    0x02C00000,
                    0x01800000,
                    erase_size=0x00020000,
                ),
            ],
            chip_info="k230",
        ).data
    )
    return path


def _nano3s_backup_args(tmp_path: Path) -> dict[str, str]:
    """Write valid Nano 3S config backup manifest + restore-verified full receipt."""
    manifest = tmp_path / "nano3s-backup-manifest.json"
    manifest.write_text(json.dumps({"etc/avalon.conf": "a" * 64}), encoding="utf-8")
    receipt = tmp_path / "nano3s-full-backup-receipt.json"
    receipt.write_text(
        json.dumps({
            "backup_sha256": "b" * 64,
            "restored_sha256": "b" * 64,
            "restore_verified": True,
        }),
        encoding="utf-8",
    )
    return {
        "backup_manifest": str(manifest),
        "full_backup_receipt": str(receipt),
    }


def _k230_args(firmware: Path | None, **overrides) -> argparse.Namespace:
    base = dict(
        firmware=str(firmware) if firmware else None,
        output_format="json",
        yes=False,
        dry_run=True,
        serial=None,
        list_ports=False,
        k230="nano3s",
        k230_list=False,
        k230_probe_only=False,
        k230_loader=None,
        erase_data=False,
        no_data_erase=False,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _nano3_release_verification(firmware: Path) -> SimpleNamespace:
    firmware_bytes = firmware.read_bytes()
    return SimpleNamespace(
        model="nano3",
        manifest_sha256="b" * 64,
        image_sha256=hashlib.sha256(firmware_bytes).hexdigest(),
        donor_revision="test-donor",
        model_profile_revision="nano3-kdimg-release-r1-recovery-master",
        fingerprint_profile_revision="test-fingerprint-profile",
        mutation_slots=("rootfs_1", "rootfs_2"),
        rollback_sha256=hashlib.sha256(firmware_bytes).hexdigest(),
        rollback_path=firmware.resolve(),
        rollback_size_bytes=len(firmware_bytes),
        proof_level="bench-stock-hashing-observed",
        release_phase="production",
        live_proof_id="nano3-live-proof.json",
        live_proof_sha256="a" * 64,
        live_proof_signature_sha256="b" * 64,
        live_proof_unit_asset_id="nano3-unit-test-0001",
        promotion_scope="exact-unit",
        predecessor_manifest_sha256="c" * 64,
        predecessor_deployment_permit_sha256="d" * 64,
        promotion_operation_nonce="e" * 64,
        execution_profile="nano3-rootfs-recovery-first-r1",
        authorization_class="nano3-protected-coexistence",
        qualification_record_id="nano3-test-qualified-chain-1",
        qualification_record_sha256="e" * 64,
        safety_trust_anchor_id="ed25519-sha256:" + "f" * 64,
        safety_public_key_sha256="f" * 64,
        authorizes_device_contact=True,
        safety_public_key=b"S" * 32,
        hardware_revision="nano3-test-hw-r1",
        fixture_asset_id="fixture-test-0001",
        charger_asset_id="charger-test-0001",
        cable_asset_id="cable-test-0001",
    )


def _nano3_boundary_fingerprint(
    *,
    model: str = "nano3",
    profile_revision: str = "test-fingerprint-profile",
    verdict: str = "accepted_stock_revision",
    accepted_revision: str | None = "test-donor",
) -> K230FingerprintResult:
    return K230FingerprintResult(
        model=model,
        display_name="Avalon Nano 3",
        profile_revision=profile_revision,
        verdict=verdict,
        accepted_revision=accepted_revision,
        fingerprint_sha256="d" * 64,
        capacity=0x08000000,
        block_size=0x800,
        erase_size=0x20000,
        media_type=1,
        bytes_read=0x6000,
        windows=(),
    )


def _run_rows(args: argparse.Namespace, dry_run: bool) -> dict:
    flash_cmd._k230_flash(flash_cmd.Console(), args, args.k230, fmt="json", dry_run=dry_run)
    return None  # rows parsed by the caller via capsys


def _last_row(capsys) -> dict:
    return json.loads(capsys.readouterr().out)["results"][0]


def test_destructive_open_requires_unique_stable_topology(monkeypatch):
    calls = []

    class Transport:
        def find(self, **kwargs):
            calls.append(("find", kwargs))

        def require_usb_topology(self):
            calls.append(("topology", {}))
            return _TEST_USB_TOPOLOGY

        def open(self):
            calls.append(("open", {}))

    transport = Transport()
    monkeypatch.setattr(flash_cmd.k230_kburn, "K230Kburn", lambda: transport)

    opened, topology = flash_cmd._k230_open_destructive()

    assert opened is transport
    assert topology == _TEST_USB_TOPOLOGY
    assert calls == [
        ("find", {"require_unique": True, "require_topology": True}),
        ("topology", {}),
        ("open", {}),
    ]


def test_nano3_schema_classification_never_becomes_mutation_capability(
    monkeypatch,
):
    monkeypatch.setattr(
        flash_cmd,
        "require_nano3_runtime_schema",
        lambda **_kwargs: object(),
    )

    refusal = flash_cmd._nano3_destructive_runtime_refusal()

    assert "schema classification" in refusal
    assert "never a verified mutation capability" in refusal
    assert "before USB contact" in refusal


# --------------------------------------------------------------- local-only


def test_dry_run_verifies_and_reports_local_artifact_only(
    tmp_path, capsys, monkeypatch
):
    fw = _kdimg_file(tmp_path)
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("dry run contacted USB")),
    )
    args = _k230_args(fw, dry_run=True)
    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=True
    )
    row = _last_row(capsys)
    assert rc == 0
    assert row["success"] is True
    assert row["operation"] == "k230_usb"
    assert row["image_type"] == "kdimg"
    assert row["flash_state"] == flash_cmd.FLASH_STATE_DRY_RUN_READY
    assert row["proof_ladder_state"] == flash_cmd.FLASH_STATE_DRY_RUN_READY
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_LOCAL_ARTIFACT_ONLY
    assert row["transfer_state"] == flash_cmd.TRANSFER_STATE_NOT_STARTED
    assert "persistent data preserved" in row["detail"]
    assert "executor k230-erase-set-then-write-set-r1" in row["detail"]
    assert "no device contacted" in row["detail"]


def test_nano3_rootfs_dry_run_reports_recovery_executor_without_usb(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    monkeypatch.setattr(
        flash_cmd,
        "verify_k230_release_bundle",
        lambda **kwargs: SimpleNamespace(
            manifest_sha256="b" * 64,
            image_sha256=hashlib.sha256(Path(kwargs["image_path"]).read_bytes()).hexdigest(),
            donor_revision="test-donor",
            model_profile_revision="test-release-profile",
            fingerprint_profile_revision="test-fingerprint-profile",
            mutation_slots=("rootfs_1", "rootfs_2"),
            rollback_sha256="d" * 64,
            proof_level="bench-stock-hashing-observed",
            release_phase="production",
            live_proof_id="nano3-live-proof.json",
            live_proof_sha256="a" * 64,
            live_proof_signature_sha256="b" * 64,
            live_proof_unit_asset_id="nano3-unit-test-0001",
            promotion_scope="exact-unit",
            predecessor_manifest_sha256="c" * 64,
            predecessor_deployment_permit_sha256="d" * 64,
            promotion_operation_nonce="e" * 64,
            execution_profile="nano3-rootfs-recovery-first-r1",
            authorization_class="nano3-protected-coexistence",
            qualification_record_id="nano3-test-qualified-chain-1",
            qualification_record_sha256="e" * 64,
            safety_trust_anchor_id="ed25519-sha256:" + "f" * 64,
            safety_public_key_sha256="f" * 64,
            authorizes_device_contact=True,
        ),
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("dry run contacted USB")),
    )
    args = _k230_args(fw, k230="nano3", dry_run=True)
    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=True
    )
    row = _last_row(capsys)
    assert rc == 0
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_LOCAL_ARTIFACT_ONLY
    assert "executor nano3-rootfs-recovery-first-r1" in row["detail"]
    assert "no device contacted" in row["detail"]


def test_signed_image_path_replacement_is_rejected_before_usb(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)

    def race_release(**kwargs):
        path = Path(kwargs["image_path"])
        replacement = bytearray(path.read_bytes())
        replacement[-1] ^= 1
        path.write_bytes(replacement)
        return SimpleNamespace(image_sha256=hashlib.sha256(replacement).hexdigest())

    monkeypatch.setattr(flash_cmd, "verify_k230_release_bundle", race_release)
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("TOCTOU rejection contacted USB")),
    )
    args = _k230_args(fw, k230="nano3", dry_run=False, yes=True)
    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )
    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["success"] is False
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "changed during local admission" in row["detail"]


def test_destructive_nano3_requires_deployment_permit_before_loader_or_usb(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    monkeypatch.setattr(
        flash_cmd,
        "verify_k230_release_bundle",
        lambda **_kwargs: _nano3_release_verification(fw),
    )
    monkeypatch.setattr(
        flash_cmd,
        "find_loader_file",
        lambda: (_ for _ in ()).throw(AssertionError("permit gate reached loader")),
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("permit gate contacted USB")),
    )
    args = _k230_args(fw, k230="nano3", dry_run=False, yes=True)

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "--k230-deployment-permit" in row["detail"]
    assert "--k230-unit-asset-id" in row["detail"]


def test_historical_release_verification_cannot_authorize_usb_contact(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    verification = _nano3_release_verification(fw)
    verification.authorizes_device_contact = False
    monkeypatch.setattr(
        flash_cmd,
        "verify_k230_release_bundle",
        lambda **_kwargs: verification,
    )
    monkeypatch.setattr(
        flash_cmd,
        "find_loader_file",
        lambda: (_ for _ in ()).throw(
            AssertionError("historical verification reached loader")
        ),
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(
            AssertionError("historical verification contacted USB")
        ),
    )
    args = _k230_args(fw, k230="nano3", dry_run=False, yes=True)

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "historical/rehearsal mode" in row["detail"]
    assert "cannot authorize device contact" in row["detail"]


def test_nano3_production_promotion_rejects_a_different_permitted_unit_before_usb(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    permit_path = tmp_path / "deployment-permit.json"
    signature_path = tmp_path / "deployment-permit.sig"
    permit_path.write_bytes(b"{}\n")
    signature_path.write_bytes(b"S" * 64)
    monkeypatch.setattr(
        flash_cmd,
        "verify_k230_release_bundle",
        lambda **_kwargs: _nano3_release_verification(fw),
    )
    monkeypatch.setattr(
        flash_cmd,
        "verify_nano3_deployment_permit",
        lambda **_kwargs: SimpleNamespace(
            permit=SimpleNamespace(
                permit_id="nano3-deploy-test-other-unit",
                operation_nonce="1" * 64,
                validity=SimpleNamespace(expires_at_utc=2_000_000_900),
                target=SimpleNamespace(
                    unit_asset_id="nano3-unit-test-0002",
                    hardware_revision="nano3-test-hw-r1",
                ),
            ),
            permit_sha256="a" * 64,
            verification_time_utc=2_000_000_000,
        ),
    )
    monkeypatch.setattr(
        flash_cmd,
        "find_loader_file",
        lambda: (_ for _ in ()).throw(AssertionError("unit gate reached loader")),
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("unit gate contacted USB")),
    )
    args = _k230_args(
        fw,
        k230="nano3",
        dry_run=False,
        yes=True,
        k230_deployment_permit=str(permit_path),
        k230_deployment_permit_signature=str(signature_path),
        k230_unit_asset_id="nano3-unit-test-0002",
    )

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "promotion is exact-unit" in row["detail"]
    assert "different Nano 3 asset" in row["detail"]


def test_nano3_production_permit_cannot_reuse_predecessor_nonce_before_usb(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    permit_path = tmp_path / "deployment-permit.json"
    signature_path = tmp_path / "deployment-permit.sig"
    permit_path.write_bytes(b"{}\n")
    signature_path.write_bytes(b"S" * 64)
    release = _nano3_release_verification(fw)
    monkeypatch.setattr(
        flash_cmd, "verify_k230_release_bundle", lambda **_kwargs: release
    )
    monkeypatch.setattr(
        flash_cmd,
        "verify_nano3_deployment_permit",
        lambda **_kwargs: SimpleNamespace(
            permit=SimpleNamespace(
                permit_id="nano3-deploy-test-reused-nonce",
                operation_nonce=release.promotion_operation_nonce,
                validity=SimpleNamespace(expires_at_utc=2_000_000_900),
                target=SimpleNamespace(
                    unit_asset_id="nano3-unit-test-0001",
                    hardware_revision="nano3-test-hw-r1",
                ),
            ),
            permit_sha256="a" * 64,
            verification_time_utc=2_000_000_000,
        ),
    )
    monkeypatch.setattr(
        flash_cmd,
        "find_loader_file",
        lambda: (_ for _ in ()).throw(AssertionError("nonce gate reached loader")),
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("nonce gate contacted USB")),
    )
    args = _k230_args(
        fw,
        k230="nano3",
        dry_run=False,
        yes=True,
        k230_deployment_permit=str(permit_path),
        k230_deployment_permit_signature=str(signature_path),
        k230_unit_asset_id="nano3-unit-test-0001",
    )

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "reuses the predecessor operation nonce" in row["detail"]


def test_nano3_permit_is_retained_and_reverified_immediately_before_usb(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    permit_path = tmp_path / "deployment-permit.json"
    signature_path = tmp_path / "deployment-permit.sig"
    original_record = b'{"retained":"original"}\n'
    original_signature = b"S" * 64
    permit_path.write_bytes(original_record)
    signature_path.write_bytes(original_signature)
    loader = tmp_path / "loader_spi_nand.bin"
    loader.write_bytes(b"loader")
    monkeypatch.setattr(
        flash_cmd,
        "verify_k230_release_bundle",
        lambda **_kwargs: _nano3_release_verification(fw),
    )
    monkeypatch.setattr(flash_cmd, "find_loader_file", lambda: loader)
    monkeypatch.setattr(
        flash_cmd, "load_trusted_read_lba_loader", lambda _path: b"trusted-loader"
    )
    calls = []

    def verify_permit(**kwargs):
        calls.append((kwargs["record_bytes"], kwargs["signature"]))
        if len(calls) == 1:
            permit_path.write_bytes(b'{"replaced":true}\n')
        return SimpleNamespace(
            permit=SimpleNamespace(
                permit_id="nano3-deploy-test-1",
                operation_nonce="1" * 64,
                validity=SimpleNamespace(expires_at_utc=2_000_000_900),
                target=SimpleNamespace(
                    unit_asset_id="nano3-unit-test-0001",
                    hardware_revision="nano3-test-hw-r1",
                ),
            ),
            permit_sha256="a" * 64,
            verification_time_utc=2_000_000_000 + len(calls),
        )

    monkeypatch.setattr(flash_cmd, "verify_nano3_deployment_permit", verify_permit)
    usb_calls = []

    def stop_at_usb():
        usb_calls.append(True)
        raise flash_cmd.k230_kburn.K230Error("intentional test stop at USB")

    monkeypatch.setattr(flash_cmd, "_k230_open_destructive", stop_at_usb)
    args = _k230_args(
        fw,
        k230="nano3",
        dry_run=False,
        yes=True,
        k230_deployment_permit=str(permit_path),
        k230_deployment_permit_signature=str(signature_path),
        k230_unit_asset_id="nano3-unit-test-0001",
    )

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert calls == [
        (original_record, original_signature),
        (original_record, original_signature),
    ]
    assert usb_calls == []
    assert "destructive runtime is disabled before USB contact" in (
        _last_row(capsys)["detail"]
    )


def test_nano3_permit_clock_regression_is_rejected_before_usb(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    permit_path = tmp_path / "deployment-permit.json"
    signature_path = tmp_path / "deployment-permit.sig"
    permit_path.write_bytes(b"{}\n")
    signature_path.write_bytes(b"S" * 64)
    loader = tmp_path / "loader_spi_nand.bin"
    loader.write_bytes(b"loader")
    monkeypatch.setattr(
        flash_cmd,
        "verify_k230_release_bundle",
        lambda **_kwargs: _nano3_release_verification(fw),
    )
    monkeypatch.setattr(flash_cmd, "find_loader_file", lambda: loader)
    monkeypatch.setattr(
        flash_cmd, "load_trusted_read_lba_loader", lambda _path: b"trusted-loader"
    )
    times = iter((2_000_000_100, 2_000_000_099))

    def verify_permit(**_kwargs):
        return SimpleNamespace(
            permit=SimpleNamespace(
                permit_id="nano3-deploy-test-1",
                operation_nonce="1" * 64,
                validity=SimpleNamespace(expires_at_utc=2_000_000_900),
                target=SimpleNamespace(
                    unit_asset_id="nano3-unit-test-0001",
                    hardware_revision="nano3-test-hw-r1",
                ),
            ),
            permit_sha256="a" * 64,
            verification_time_utc=next(times),
        )

    monkeypatch.setattr(flash_cmd, "verify_nano3_deployment_permit", verify_permit)
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (_ for _ in ()).throw(AssertionError("clock rollback contacted USB")),
    )
    args = _k230_args(
        fw,
        k230="nano3",
        dry_run=False,
        yes=True,
        k230_deployment_permit=str(permit_path),
        k230_deployment_permit_signature=str(signature_path),
        k230_unit_asset_id="nano3-unit-test-0001",
    )

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "identity/time regressed" in row["detail"]


def test_nano3_runtime_policy_blocks_before_executor_rollback_rehash(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    rollback = tmp_path / "STOCK_NANO3_RESTORE.kdimg"
    rollback.write_bytes(b"verified rollback bytes")
    release = _nano3_release_verification(fw)
    release.rollback_path = rollback.resolve()
    release.rollback_size_bytes = rollback.stat().st_size
    release.rollback_sha256 = hashlib.sha256(rollback.read_bytes()).hexdigest()
    permit_path = tmp_path / "deployment-permit.json"
    signature_path = tmp_path / "deployment-permit.sig"
    permit_path.write_bytes(b"{}\n")
    signature_path.write_bytes(b"S" * 64)
    loader = tmp_path / "loader_spi_nand.bin"
    loader.write_bytes(b"loader")
    monkeypatch.setattr(
        flash_cmd, "verify_k230_release_bundle", lambda **_kwargs: release
    )
    monkeypatch.setattr(flash_cmd, "find_loader_file", lambda: loader)
    monkeypatch.setattr(
        flash_cmd, "load_trusted_read_lba_loader", lambda _path: b"trusted-loader"
    )

    permit_calls = []

    def verify_permit(**kwargs):
        permit_calls.append((kwargs["record_bytes"], kwargs["signature"]))
        return SimpleNamespace(
            permit=SimpleNamespace(
                permit_id="nano3-deploy-test-1",
                operation_nonce="1" * 64,
                validity=SimpleNamespace(expires_at_utc=2_000_000_900),
                target=SimpleNamespace(
                    unit_asset_id="nano3-unit-test-0001",
                    hardware_revision="nano3-test-hw-r1",
                ),
            ),
            permit_sha256="a" * 64,
            verification_time_utc=2_000_000_000 + len(permit_calls),
        )

    monkeypatch.setattr(flash_cmd, "verify_nano3_deployment_permit", verify_permit)

    transport = SimpleNamespace(
        dev=None,
        detect_mode=lambda: flash_cmd.k230_kburn.DEV_BROM,
        close=lambda: None,
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (transport, _TEST_USB_TOPOLOGY),
    )
    monkeypatch.setattr(
        flash_cmd,
        "ensure_loader_mode",
        lambda tp, _loader, reenum: (tp, True),
    )
    erase_calls = []

    def executor(_tp, _image, _model, **kwargs):
        rollback.write_bytes(b"tampered rollback bytes")
        kwargs["before_erase"](_nano3_boundary_fingerprint())
        erase_calls.append("erase")
        raise AssertionError("executor crossed a rejected erase boundary")

    monkeypatch.setattr(flash_cmd, "flash_image", executor)
    args = _k230_args(
        fw,
        k230="nano3",
        dry_run=False,
        yes=True,
        k230_deployment_permit=str(permit_path),
        k230_deployment_permit_signature=str(signature_path),
        k230_unit_asset_id="nano3-unit-test-0001",
    )

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert erase_calls == []
    assert len(permit_calls) == 2
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "destructive runtime is disabled before USB contact" in row["detail"]


@pytest.mark.parametrize(
    "fingerprint_kwargs",
    (
        {"profile_revision": "wrong-profile"},
        {"model": "nano3s"},
        {"verdict": "unknown_nand_fingerprint", "accepted_revision": None},
        {"accepted_revision": "wrong-donor"},
    ),
    ids=("profile", "model", "unaccepted", "donor"),
)
def test_nano3_runtime_policy_blocks_before_live_fingerprint_callback(
    tmp_path, capsys, monkeypatch, fingerprint_kwargs
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    permit_path = tmp_path / "deployment-permit.json"
    signature_path = tmp_path / "deployment-permit.sig"
    permit_path.write_bytes(b"{}\n")
    signature_path.write_bytes(b"S" * 64)
    loader = tmp_path / "loader_spi_nand.bin"
    loader.write_bytes(b"loader")
    release = _nano3_release_verification(fw)
    monkeypatch.setattr(
        flash_cmd, "verify_k230_release_bundle", lambda **_kwargs: release
    )
    monkeypatch.setattr(flash_cmd, "find_loader_file", lambda: loader)
    monkeypatch.setattr(
        flash_cmd, "load_trusted_read_lba_loader", lambda _path: b"trusted-loader"
    )
    verification_times = iter((2_000_000_100, 2_000_000_200))

    def verify_permit(**_kwargs):
        return SimpleNamespace(
            permit=SimpleNamespace(
                permit_id="nano3-deploy-test-1",
                operation_nonce="1" * 64,
                validity=SimpleNamespace(expires_at_utc=2_000_000_900),
                target=SimpleNamespace(
                    unit_asset_id="nano3-unit-test-0001",
                    hardware_revision="nano3-test-hw-r1",
                ),
            ),
            permit_sha256="a" * 64,
            verification_time_utc=next(verification_times),
        )

    monkeypatch.setattr(flash_cmd, "verify_nano3_deployment_permit", verify_permit)
    transport = SimpleNamespace(
        dev=None,
        detect_mode=lambda: flash_cmd.k230_kburn.DEV_BROM,
        close=lambda: None,
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (transport, _TEST_USB_TOPOLOGY),
    )
    monkeypatch.setattr(
        flash_cmd,
        "ensure_loader_mode",
        lambda tp, _loader, reenum: (tp, True),
    )
    consumed = []
    monkeypatch.setattr(
        flash_cmd,
        "consume_nano3_deployment_permit_once",
        lambda **kwargs: consumed.append(kwargs),
    )

    def executor(_tp, _image, _model, **kwargs):
        kwargs["before_erase"](_nano3_boundary_fingerprint(**fingerprint_kwargs))
        raise AssertionError("executor crossed a rejected erase boundary")

    monkeypatch.setattr(flash_cmd, "flash_image", executor)
    args = _k230_args(
        fw,
        k230="nano3",
        dry_run=False,
        yes=True,
        k230_deployment_permit=str(permit_path),
        k230_deployment_permit_signature=str(signature_path),
        k230_unit_asset_id="nano3-unit-test-0001",
    )

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert consumed == []
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "destructive runtime is disabled before USB contact" in row["detail"]


def test_nano3_runtime_policy_blocks_before_destructive_permit_age_check(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    permit_path = tmp_path / "deployment-permit.json"
    signature_path = tmp_path / "deployment-permit.sig"
    permit_record = b'{"retained":"permit"}\n'
    permit_signature = b"S" * 64
    permit_path.write_bytes(permit_record)
    signature_path.write_bytes(permit_signature)
    loader = tmp_path / "loader_spi_nand.bin"
    loader.write_bytes(b"loader")
    monkeypatch.setattr(
        flash_cmd,
        "verify_k230_release_bundle",
        lambda **_kwargs: _nano3_release_verification(fw),
    )
    monkeypatch.setattr(flash_cmd, "find_loader_file", lambda: loader)
    monkeypatch.setattr(
        flash_cmd, "load_trusted_read_lba_loader", lambda _path: b"trusted-loader"
    )

    verification_times = iter((2_000_000_100, 2_000_000_200, 2_000_000_601))
    permit_calls = []

    def verify_permit(**kwargs):
        permit_calls.append((kwargs["record_bytes"], kwargs["signature"]))
        return SimpleNamespace(
            permit=SimpleNamespace(
                permit_id="nano3-deploy-test-1",
                operation_nonce="1" * 64,
                validity=SimpleNamespace(expires_at_utc=2_000_000_900),
                target=SimpleNamespace(
                    unit_asset_id="nano3-unit-test-0001",
                    hardware_revision="nano3-test-hw-r1",
                ),
            ),
            permit_sha256="a" * 64,
            verification_time_utc=next(verification_times),
        )

    monkeypatch.setattr(flash_cmd, "verify_nano3_deployment_permit", verify_permit)
    transport = SimpleNamespace(
        dev=None,
        detect_mode=lambda: flash_cmd.k230_kburn.DEV_BROM,
        close=lambda: None,
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (transport, _TEST_USB_TOPOLOGY),
    )
    monkeypatch.setattr(
        flash_cmd,
        "ensure_loader_mode",
        lambda tp, _loader, reenum: (tp, True),
    )
    erase_calls = []

    def executor(_tp, _image, _model, **kwargs):
        kwargs["before_erase"](_nano3_boundary_fingerprint())
        erase_calls.append("erase")
        raise AssertionError("executor crossed a rejected erase boundary")

    monkeypatch.setattr(flash_cmd, "flash_image", executor)
    args = _k230_args(
        fw,
        k230="nano3",
        dry_run=False,
        yes=True,
        k230_deployment_permit=str(permit_path),
        k230_deployment_permit_signature=str(signature_path),
        k230_unit_asset_id="nano3-unit-test-0001",
    )

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert erase_calls == []
    assert permit_calls == [(permit_record, permit_signature)] * 2
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "destructive runtime is disabled before USB contact" in row["detail"]


def test_nano3_runtime_policy_blocks_before_local_nonce_consumption(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    permit_path = tmp_path / "deployment-permit.json"
    signature_path = tmp_path / "deployment-permit.sig"
    permit_path.write_bytes(b'/* retained permit bytes */\n')
    signature_path.write_bytes(b"S" * 64)
    loader = tmp_path / "loader_spi_nand.bin"
    loader.write_bytes(b"loader")
    release = _nano3_release_verification(fw)
    monkeypatch.setattr(
        flash_cmd, "verify_k230_release_bundle", lambda **_kwargs: release
    )
    monkeypatch.setattr(flash_cmd, "find_loader_file", lambda: loader)
    monkeypatch.setattr(
        flash_cmd, "load_trusted_read_lba_loader", lambda _path: b"trusted-loader"
    )

    verification_times = iter((2_000_000_100, 2_000_000_200, 2_000_000_300))

    def verify_permit(**_kwargs):
        return SimpleNamespace(
            permit=SimpleNamespace(
                permit_id="nano3-deploy-test-1",
                operation_nonce="1" * 64,
                validity=SimpleNamespace(expires_at_utc=2_000_000_900),
                target=SimpleNamespace(
                    unit_asset_id="nano3-unit-test-0001",
                    hardware_revision="nano3-test-hw-r1",
                ),
            ),
            permit_sha256="a" * 64,
            verification_time_utc=next(verification_times),
        )

    monkeypatch.setattr(flash_cmd, "verify_nano3_deployment_permit", verify_permit)
    consumed = []
    monkeypatch.setattr(
        flash_cmd,
        "consume_nano3_deployment_permit_once",
        lambda **kwargs: consumed.append(kwargs),
    )
    transport = SimpleNamespace(
        dev=None,
        detect_mode=lambda: flash_cmd.k230_kburn.DEV_BROM,
        close=lambda: None,
    )
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (transport, _TEST_USB_TOPOLOGY),
    )
    monkeypatch.setattr(
        flash_cmd,
        "ensure_loader_mode",
        lambda tp, _loader, reenum: (tp, True),
    )

    def executor(_tp, _image, _model, **kwargs):
        kwargs["before_erase"](_nano3_boundary_fingerprint())
        raise flash_cmd.K230FlashError("intentional stop after permit consumption")

    monkeypatch.setattr(flash_cmd, "flash_image", executor)
    args = _k230_args(
        fw,
        k230="nano3",
        dry_run=False,
        yes=True,
        k230_deployment_permit=str(permit_path),
        k230_deployment_permit_signature=str(signature_path),
        k230_unit_asset_id="nano3-unit-test-0001",
    )

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert consumed == []
    row = _last_row(capsys)
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "destructive runtime is disabled before USB contact" in row["detail"]


def test_nano3_operator_plan_prints_actual_recovery_verify_active_order(
    tmp_path, capsys
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    plan = flash_cmd.load_and_plan(fw, "nano3", verify=True, erase_data=False)
    flash_cmd._k230_print_plan(flash_cmd.Console(), plan)
    output = capsys.readouterr().out

    recovery_erase = output.index("erase  0x02C00000")
    recovery_write = output.index("write  0x02C00000 rootfs_2")
    recovery_verify = output.index("verify 0x02C00000 rootfs_2")
    active_erase = output.index("erase  0x01400000")
    active_write = output.index("write  0x01400000 rootfs_1")
    active_verify = output.index("verify 0x01400000 rootfs_1")
    assert (
        recovery_erase
        < recovery_write
        < recovery_verify
        < active_erase
        < active_write
        < active_verify
    )
    assert "executor: nano3-rootfs-recovery-first-r1" in output


def test_parser_documents_explicit_data_policy_and_rejects_conflict():
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    flash_cmd.register(subparsers)
    help_text = subparsers.choices["flash"].format_help()
    normalized_help = " ".join(help_text.split())
    assert "--erase-data" in normalized_help
    assert "saved Wi-Fi and device configuration" in normalized_help
    assert "preserved by default" in normalized_help
    with pytest.raises(SystemExit):
        parser.parse_args(["flash", "--erase-data", "--no-data-erase"])


def test_missing_firmware_fails_without_device(tmp_path, capsys):
    args = _k230_args(None)
    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=True
    )
    row = _last_row(capsys)
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["success"] is False
    assert "--firmware/-f" in row["detail"]


def test_missing_file_fails(tmp_path, capsys):
    args = _k230_args(tmp_path / "nope.kdimg")
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=True)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "not found" in row["detail"]


def test_tampered_kdimg_is_rejected_before_device_contact(tmp_path, capsys):
    fw = _kdimg_file(tmp_path)
    blob = bytearray(fw.read_bytes())
    blob[0x40] ^= 0xFF  # corrupt inside the header (CRC-guarded region)
    fw.write_bytes(bytes(blob))
    args = _k230_args(fw)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=True)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "kdimg rejected" in row["detail"]
    assert row["flash_state"] == flash_cmd.FLASH_STATE_FAILED


def test_no_yes_stops_at_confirmation_required(tmp_path, capsys):
    fw = _kdimg_file(tmp_path)
    args = _k230_args(fw, dry_run=False, yes=False)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is False
    assert row["flash_state"] == flash_cmd.FLASH_STATE_CONFIRMATION_REQUIRED
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert row["confirmation_state"] == flash_cmd.CONFIRMATION_STATE_REQUIRED


def test_unknown_model_rejected(tmp_path, capsys):
    fw = _kdimg_file(tmp_path)
    args = _k230_args(fw)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "s9", fmt="json", dry_run=True)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "unknown K230 model" in row["detail"]


def test_unevidenced_model_geometry_rejected_before_device_contact(
    tmp_path, capsys, monkeypatch
):
    fw = _kdimg_file(tmp_path)

    def device_contact_forbidden():
        raise AssertionError("device must not be contacted")

    monkeypatch.setattr(flash_cmd, "_k230_open_destructive", device_contact_forbidden)
    args = _k230_args(fw, k230="mini3", dry_run=False, yes=True, erase_data=True)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "mini3", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "data-partition geometry" in row["detail"]


def test_conflicting_programmatic_data_flags_fail_before_device_contact(
    tmp_path, capsys, monkeypatch
):
    fw = _kdimg_file(tmp_path)

    def device_contact_forbidden():
        raise AssertionError("device must not be contacted")

    monkeypatch.setattr(flash_cmd, "_k230_open_destructive", device_contact_forbidden)
    args = _k230_args(
        fw,
        dry_run=False,
        yes=True,
        erase_data=True,
        no_data_erase=True,
    )
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "mutually exclusive" in row["detail"]


def test_untrusted_loader_is_rejected_before_usb_contact(
    tmp_path, capsys, monkeypatch
):
    fw = _kdimg_file(tmp_path)
    loader = tmp_path / "loader_spi_nand.bin"
    loader.write_bytes(b"not the reviewed loader")

    def device_contact_forbidden():
        raise AssertionError("untrusted loader must fail before USB contact")

    monkeypatch.setattr(flash_cmd, "_k230_open_destructive", device_contact_forbidden)
    args = _k230_args(
        fw,
        dry_run=False,
        yes=True,
        k230_loader=str(loader),
        **_nano3s_backup_args(tmp_path),
    )
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "untrusted SPI-NAND loader" in row["detail"]


# ------------------------------------------------------------- device paths


def _mock_transport(monkeypatch, mode: str = "loader", **kwargs):
    dev = KBurnMockDevice(mode=mode, **kwargs)
    tp = K230Kburn(dev=dev)
    tp.open()
    monkeypatch.setattr(flash_cmd, "_k230_open_first", lambda: tp)
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (tp, _TEST_USB_TOPOLOGY),
    )
    return tp, dev


def _mock_attested_brom_flash(monkeypatch, **kwargs):
    brom_dev = KBurnMockDevice(mode="brom")
    brom_tp = K230Kburn(dev=brom_dev)
    brom_tp.open()
    loader_dev = KBurnMockDevice(mode="loader", **kwargs)
    loader_tp = K230Kburn(dev=loader_dev)
    loader_tp.open()
    monkeypatch.setattr(
        flash_cmd,
        "_k230_open_destructive",
        lambda: (brom_tp, _TEST_USB_TOPOLOGY),
    )

    def upload(current, loader, reenum):
        assert current is brom_tp
        assert loader
        return loader_tp, True

    def accepted(transport, model):
        transport.probe()
        info = transport.get_info()
        return K230FingerprintResult(
            model=model,
            display_name="Avalon Nano 3S",
            profile_revision="test-fingerprint-profile",
            verdict="accepted_stock_revision",
            accepted_revision="test-donor",
            fingerprint_sha256="d" * 64,
            capacity=info.capacity,
            block_size=info.block_size,
            erase_size=info.erase_size,
            media_type=info.media_type,
            bytes_read=0x3000,
            windows=(),
        )

    monkeypatch.setattr(flash_cmd, "ensure_loader_mode", upload)
    monkeypatch.setattr(flasher_module, "fingerprint_device", accepted)
    return loader_tp, loader_dev


def test_probe_only_is_read_only(tmp_path, capsys, monkeypatch):
    fw = _kdimg_file(tmp_path)
    tp, dev = _mock_transport(monkeypatch)
    args = _k230_args(fw, dry_run=False, k230_probe_only=True)
    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False
    )
    row = _last_row(capsys)
    assert rc == 0
    assert row["success"] is True
    assert "mode=loader" in row["detail"]
    assert "capacity=0x10000000" in row["detail"]  # mock 256 MiB
    # Read-only: nothing was erased or written.
    assert dev.erases == []
    assert dev.nand_writes == []


def test_probe_only_never_flashes_even_with_yes(tmp_path, capsys, monkeypatch):
    fw = _kdimg_file(tmp_path)
    tp, dev = _mock_transport(monkeypatch)
    args = _k230_args(fw, dry_run=False, k230_probe_only=True, yes=True)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert "read-only probe" in row["detail"]
    assert dev.erases == []
    assert dev.nand_writes == []


def test_full_flash_with_yes_earns_upload_accepted(tmp_path, capsys, monkeypatch):
    fw = _kdimg_file(tmp_path)
    tp, dev = _mock_attested_brom_flash(monkeypatch)
    args = _k230_args(fw, dry_run=False, yes=True, **_nano3s_backup_args(tmp_path))
    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False
    )
    row = _last_row(capsys)
    assert rc == 0
    assert row["success"] is True
    assert row["flash_state"] == flash_cmd.FLASH_STATE_COMPLETED
    assert row["transfer_state"] == flash_cmd.TRANSFER_STATE_UPLOADED
    assert row["proof_ladder_state"] == flash_cmd.PROOF_LADDER_UPLOAD_ACCEPTED
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_IMAGE_WRITTEN_ONLY
    assert row["confirmation_state"] == flash_cmd.CONFIRMATION_STATE_ACKNOWLEDGED_YES
    # The device got system erase + write + reboot; persistent data was kept.
    assert len(dev.erases) == 2  # boot_ubi + rootfs_ubi; no data fallback
    assert len(dev.nand_writes) == 2
    assert dev.reboot_mark == 0x52626F74
    assert "persistent data preserved" in row["detail"]
    assert "fingerprint test-donor" in row["detail"]
    assert "boot proof pending" in row["detail"]


def test_nano3_runtime_policy_blocks_real_executor_before_ledger_or_erase(
    tmp_path, capsys, monkeypatch
):
    fw = _nano3_rootfs_kdimg_file(tmp_path)
    permit_path = tmp_path / "deployment-permit.json"
    signature_path = tmp_path / "deployment-permit.sig"
    permit_path.write_bytes(b"{}\n")
    signature_path.write_bytes(b"S" * 64)
    loader = tmp_path / "loader_spi_nand.bin"
    loader.write_bytes(b"loader")
    release = _nano3_release_verification(fw)
    monkeypatch.setattr(
        flash_cmd, "verify_k230_release_bundle", lambda **_kwargs: release
    )
    monkeypatch.setattr(flash_cmd, "find_loader_file", lambda: loader)
    monkeypatch.setattr(
        flash_cmd, "load_trusted_read_lba_loader", lambda _path: b"trusted-loader"
    )
    verification_times = iter((2_000_000_100, 2_000_000_200, 2_000_000_300))

    def verify_permit(**_kwargs):
        return SimpleNamespace(
            permit=SimpleNamespace(
                permit_id="nano3-deploy-test-real-ledger",
                operation_nonce="1" * 64,
                validity=SimpleNamespace(expires_at_utc=2_000_000_900),
                target=SimpleNamespace(
                    unit_asset_id="nano3-unit-test-0001",
                    hardware_revision="nano3-test-hw-r1",
                ),
            ),
            permit_sha256="a" * 64,
            verification_time_utc=next(verification_times),
        )

    monkeypatch.setattr(flash_cmd, "verify_nano3_deployment_permit", verify_permit)
    ledger_root = tmp_path / "permit-ledger"
    monkeypatch.setattr(
        permit_consumption_module,
        "default_nano3_permit_ledger_root",
        lambda: ledger_root,
    )
    _tp, dev = _mock_attested_brom_flash(monkeypatch)
    args = _k230_args(
        fw,
        k230="nano3",
        dry_run=False,
        yes=True,
        k230_deployment_permit=str(permit_path),
        k230_deployment_permit_signature=str(signature_path),
        k230_unit_asset_id="nano3-unit-test-0001",
    )

    rc = flash_cmd._k230_flash(
        flash_cmd.Console(), args, "nano3", fmt="json", dry_run=False
    )

    row = _last_row(capsys)
    receipts = list(ledger_root.glob("*.json"))
    assert rc == flash_cmd.K230_EXIT_FAILURE
    assert row["success"] is False
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert "destructive runtime is disabled before USB contact" in row["detail"]
    assert receipts == []
    assert dev.erases == []
    assert dev.nand_writes == []


def test_explicit_erase_data_adds_model_fallback(tmp_path, capsys, monkeypatch):
    fw = _kdimg_file(tmp_path)
    _tp, dev = _mock_attested_brom_flash(monkeypatch)
    args = _k230_args(fw, dry_run=False, yes=True, erase_data=True, **_nano3s_backup_args(tmp_path))
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is True
    assert dev.erases == [
        (0x00100000, 0x00400000),
        (0x00800000, 0x04000000),
        (0x0C800000, 0x03800000),
    ]
    assert "persistent data erased by explicit request" in row["detail"]


def test_destructive_flash_refuses_unattested_running_loader(
    tmp_path, capsys, monkeypatch
):
    fw = _kdimg_file(tmp_path)
    _tp, dev = _mock_transport(monkeypatch, mode="loader")
    args = _k230_args(fw, dry_run=False, yes=True, **_nano3s_backup_args(tmp_path))
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "already-running K230 loader" in row["detail"]
    assert dev.nand_reads == []
    assert dev.erases == []
    assert dev.nand_writes == []


def test_brom_device_requires_loader_file(tmp_path, capsys, monkeypatch):
    fw = _kdimg_file(tmp_path)
    _mock_transport(monkeypatch, mode="brom")
    # No --k230-loader and no bundled loader on disk.
    monkeypatch.setattr(flash_cmd, "find_loader_file", lambda *a, **k: None)
    args = _k230_args(fw, dry_run=False, yes=True, **_nano3s_backup_args(tmp_path))
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "loader" in row["detail"]


def test_k230_list_without_pyusb_prints_guidance(capsys, monkeypatch):
    if flash_cmd.k230_kburn.HAVE_PYUSB:
        pytest.skip("pyusb installed in this environment")
    monkeypatch.setattr(
        flash_cmd.k230_kburn, "list_devices", lambda: []
    )
    flash_cmd._k230_list(flash_cmd.Console(), fmt="table")
    out = capsys.readouterr().out
    assert "pip install 'dcent-toolbox[k230]'" in out


@pytest.mark.parametrize("fmt", ["table", "json", "csv"])
def test_signed_manifest_block_propagates_stable_process_exit_and_output(
    tmp_path, capsys, monkeypatch, fmt
):
    """A rendered K230 BLOCKED result must also fail the shell command."""

    fw = _kdimg_file(tmp_path)

    def reject_release(**_kwargs):
        raise flash_cmd.K230ReleaseManifestError("test signature refusal")

    def device_contact_forbidden():
        raise AssertionError("release rejection must happen before USB contact")

    monkeypatch.setattr(flash_cmd, "verify_k230_release_bundle", reject_release)
    monkeypatch.setattr(flash_cmd, "_k230_open_destructive", device_contact_forbidden)

    argv = ["flash", "--k230", "nano3s", "-f", str(fw), "--dry-run"]
    if fmt != "table":
        argv.append(f"--{fmt}")

    with pytest.raises(SystemExit) as exc_info:
        cli_app.main(argv)

    assert exc_info.value.code == flash_cmd.K230_EXIT_FAILURE
    stdout = capsys.readouterr().out
    if fmt == "json":
        row = json.loads(stdout)["results"][0]
        assert row["success"] is False
        assert row["flash_state"] == flash_cmd.FLASH_STATE_FAILED
    elif fmt == "csv":
        row = next(csv.DictReader(io.StringIO(stdout)))
        assert row["success"] == "False"
        assert row["flash_state"] == flash_cmd.FLASH_STATE_FAILED
    else:
        assert "BLOCKED" in stdout
        assert f"flash_state={flash_cmd.FLASH_STATE_FAILED}" in stdout
    assert "test signature refusal" in " ".join(stdout.split())


def test_successful_k230_dry_run_dispatch_returns_zero(tmp_path, capsys):
    fw = _kdimg_file(tmp_path)
    args = _k230_args(fw, dry_run=True)

    rc = flash_cmd.run(args)

    assert rc == 0
    row = _last_row(capsys)
    assert row["success"] is True
    assert row["flash_state"] == flash_cmd.FLASH_STATE_DRY_RUN_READY
