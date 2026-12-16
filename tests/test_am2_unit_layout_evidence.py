# SPDX-License-Identifier: GPL-3.0-only
"""Public layout/CRC/private-file controls; auth/full-backup owners are spies.

These normal controls do not sign capsules, generate keys, contact a device,
write media or claim to re-test the existing256MiB backup verifier.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
from types import SimpleNamespace
from dataclasses import replace
import zlib

import pytest

from dcent_toolbox.core import am2_unit_layout_evidence as evidence


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def retained(tmp_path, monkeypatch):
    target = "am2-s19jpro-zynq"
    backup = tmp_path / "backup"
    (backup / "full_nand").mkdir(parents=True)
    data = b"miner_hwid=public-fixture\x00firmware=1\x00\x00"
    data += b"\xff" * (131072 - 5 - len(data))
    env = (struct.pack("<I", zlib.crc32(data)) + b"\x01" + data) * 2 + b"\xff" * 262144
    (backup / "full_nand/mtd4.bin").write_bytes(env)
    partitions = [dict(dev=f"/dev/mtd{i}", name=name, path=f"full_nand/mtd{i}.bin",
                       declared_size=size, size_bytes=size, erasesize=131072,
                       sha256=sha(env) if i == 4 else "a" * 64)
                  for i, (name, size) in enumerate(evidence.EXPECTED_PARTITIONS)]
    manifest = dict(miner=dict(board_target=target, firmware="luxos", mac="02:00:00:00:00:01"),
                    partitions=partitions)
    manifest_path = backup / evidence.AM2_FULL_NAND_MANIFEST
    manifest_path.write_text(json.dumps(manifest))
    capsule = tmp_path / "capsule.tar"
    capsule.write_bytes(b"authenticated-member-owner-double")
    record = dict(schema=evidence.SCHEMA, board_target=target,
                  source_layout=evidence.SOURCE_LUXOS_DUAL_UBI,
                  observation=dict(model="Antminer X19 Miner Control Board",
                                   compatible=["xlnx,zynq-7000"], mac="02:00:00:00:00:01",
                                   boot_id="12345678-1234-1234-1234-123456789abc",
                                   configured_sku_target=target, firmware_fingerprint='ID=luxos\nVERSION_ID="recorded-fixture"\n',
                                   miner_hwid="public-fixture", firmware_selector="1",
                                   source_markers=dict(braiins=False, luxos=True),
                                   recorded_environment_sha256="b" * 64),
                  public_inputs=dict(proc_mtd="dev:    size   erasesize  name\n" + "".join(
                      f'mtd{i}: {size:08x} 00020000 "{name}"\n'
                      for i, (name, size) in enumerate(evidence.EXPECTED_PARTITIONS)),
                      fw_env_config="/dev/mtd4 0x00000 0x20000 0x20000 1\n/dev/mtd4 0x20000 0x20000 0x20000 1\n"),
                  bindings=dict(capsule_sha256=sha(capsule.read_bytes()),
                                backup_manifest_sha256=sha(manifest_path.read_bytes())))
    record_path = tmp_path / "public-unit-record.json"
    calls = []

    def capsule_owner(path, actual_target, source):
        calls.append(("capsule", Path(path), actual_target, source))
        assert (Path(path), actual_target, source) == (capsule, target, evidence.SOURCE_LUXOS_DUAL_UBI)
        return {}, sha(capsule.read_bytes())

    def backup_owner(path, actual_target, mac):
        calls.append(("backup", Path(path), actual_target, mac))
        assert (Path(path), actual_target, mac) == (backup, target, "02:00:00:00:00:01")
        return sha(manifest_path.read_bytes())

    monkeypatch.setattr(evidence, "executable_capsule_members", capsule_owner)
    monkeypatch.setattr(evidence, "validate_recovery_inputs", backup_owner)

    def save_record():
        record_path.write_text(json.dumps(record))

    def save_manifest():
        manifest_path.write_text(json.dumps(manifest))
        record["bindings"]["backup_manifest_sha256"] = sha(manifest_path.read_bytes())
        save_record()

    def inspect():
        return evidence.inspect_am2_unit_layout_evidence(record_path, artifact_dir=backup,
            capsule_path=capsule, expected_target=target, expected_source=evidence.SOURCE_LUXOS_DUAL_UBI)

    save_record()
    return SimpleNamespace(target=target, backup=backup, capsule=capsule, record=record,
        record_path=record_path, manifest=manifest, manifest_path=manifest_path,
        calls=calls, save_record=save_record, save_manifest=save_manifest, inspect=inspect)


def test_valid_retained_report_never_becomes_current_or_install_authority(retained):
    report = retained.inspect().to_dict()
    assert report["verdict"] == "retained_public_layout_and_local_artifacts_match"
    assert report["board_target"] == retained.target
    assert report["source_layout"] == evidence.SOURCE_LUXOS_DUAL_UBI
    assert report["device_contact"] == "none"
    assert [c[0] for c in retained.calls] == ["capsule", "backup"]
    assert all(report[field] is False for field in ("global_dialect_proven", "current_unit_verified",
        "remote_readback_authenticated", "authorizes_execution", "persistent_write_authorized"))
    assert report["producer_capture_required_for_fresh_summary"] is True
    assert len(report["input_rows"]) == 3
    assert all(len(row["metadata"]) == 9 and len(row["sha256"]) == 64 for row in report["input_rows"])


@pytest.mark.parametrize("field,value", [
    ("model", "Antminer S17 Miner Control Board"),
    ("compatible", ["xlnx,zynq-7000", "foreign"]),
    ("configured_sku_target", "am2-s19pro"),
    ("mac", "00:00:00:00:00:00"),
    ("mac", "01:00:00:00:00:01"),
    ("boot_id", "recent"),
    ("firmware_fingerprint", ""),
    ("miner_hwid", "unsafe value"),
    ("firmware_selector", "3"),
    ("source_markers", {"braiins": True, "luxos": True}),
    ("source_markers", {"braiins": False, "luxos": False}),
    ("recorded_environment_sha256", "bad"),
])
def test_recorded_public_identity_is_exact_and_cannot_select_another_route(retained, field, value):
    retained.record["observation"][field] = value
    retained.save_record()
    with pytest.raises(ValueError):
        retained.inspect()
    assert retained.calls == []


@pytest.mark.parametrize("field,value", [
    ("schema", "foreign"), ("board_target", "am2-s19pro"),
    ("source_layout", "braiins-dual-ubi-mtd7-mtd8"),
    ("fresh", True), ("readback_verified", True), ("private_key", "not-accepted"),
])
def test_foreign_or_claimed_authority_fields_are_not_admitted(retained, field, value):
    retained.record[field] = value
    retained.save_record()
    with pytest.raises(ValueError):
        retained.inspect()
    assert retained.calls == []


@pytest.mark.parametrize("key,value", [
    ("proc_mtd", "dev: size erasesize name\n"),
    ("proc_mtd", 'mtd7: 03900000 00020000 "firmware1"\n'),
    ("fw_env_config", "/dev/mtd5 0x0 0x20000 0x20000\n"),
    ("fw_env_config", ""),
    ("proc_mtd", "x" * 16385),
])
def test_raw_public_layout_is_parsed_not_accepted_from_a_label(retained, key, value):
    retained.record["public_inputs"][key] = value
    retained.save_record()
    with pytest.raises(ValueError):
        retained.inspect()
    assert retained.calls == []


def test_real_redundant_env_geometry_accepts_comments_without_weakening_bounds(retained):
    retained.record["public_inputs"]["fw_env_config"] = (
        "# public geometry only\n/dev/mtd4 0x0 20000 20000\n/dev/mtd4 131072 20000 20000\n")
    retained.save_record()
    assert retained.inspect().current_unit_verified is False


@pytest.mark.parametrize("field,value", [
    ("board_target", "am2-s19pro"), ("mac", "02:00:00:00:00:02"), ("firmware", "braiinsos"),
])
def test_backup_identity_must_bind_recorded_unit_and_lux_source(retained, field, value):
    retained.manifest["miner"][field] = value
    retained.save_manifest()
    with pytest.raises(ValueError, match="backup unit/source"):
        retained.inspect()
    assert retained.calls == []


@pytest.mark.parametrize("field,value", [
    ("dev", "/dev/mtd5"), ("name", "foreign"), ("path", "../elsewhere.bin"),
    ("size_bytes", 1), ("declared_size", 1), ("erasesize", 65536), ("sha256", "bad"),
])
def test_backup_roster_is_exact_before_existing_full_backup_owner(retained, field, value):
    retained.manifest["partitions"][4][field] = value
    retained.save_manifest()
    with pytest.raises(ValueError):
        retained.inspect()
    assert retained.calls == []


@pytest.mark.parametrize("owner", ["capsule", "backup"])
def test_existing_artifact_owner_failure_is_not_converted_to_verified_json(retained, monkeypatch, owner):
    def refuse(*args):
        raise ValueError("owner refused")
    monkeypatch.setattr(evidence, "executable_capsule_members" if owner == "capsule" else "validate_recovery_inputs", refuse)
    with pytest.raises(ValueError, match="owner refused"):
        retained.inspect()


@pytest.mark.parametrize("binding", ["capsule_sha256", "backup_manifest_sha256"])
def test_digest_binding_is_independent_of_recorded_success_labels(retained, binding):
    retained.record["bindings"][binding] = "e" * 64
    retained.save_record()
    with pytest.raises(ValueError, match="digest differs"):
        retained.inspect()


@pytest.mark.parametrize("field", ["crc", "record_hwid"])
def test_real_backup_environment_crc_and_hwid_are_independently_checked(retained, field):
    if field == "crc":
        path = retained.backup / "full_nand/mtd4.bin"
        body = bytearray(path.read_bytes())
        body[0] ^= 1
        body[131072] ^= 1
        path.write_bytes(body)
        retained.manifest["partitions"][4]["sha256"] = sha(body)
        retained.save_manifest()
    else:
        retained.record["observation"]["miner_hwid"] = "different-public-id"
        retained.save_record()
    with pytest.raises(ValueError):
        retained.inspect()
    assert [c[0] for c in retained.calls] == ["capsule", "backup"]


@pytest.mark.parametrize("role", ["record", "manifest", "capsule", "environment"])
def test_nonordinary_or_extra_link_input_is_refused(retained, role):
    paths = {"record": retained.record_path, "manifest": retained.manifest_path,
             "capsule": retained.capsule, "environment": retained.backup / "full_nand/mtd4.bin"}
    path = paths[role]
    os.link(path, path.with_name(path.name + ".extra-link"))
    with pytest.raises(ValueError, match="single-link"):
        retained.inspect()


@pytest.mark.parametrize("directory", ["backup", "full_nand"])
def test_backup_directory_symlink_cannot_redirect_local_verification(retained, directory):
    path = retained.backup if directory == "backup" else retained.backup / "full_nand"
    moved = path.with_name(path.name + "-real")
    path.rename(moved)
    path.symlink_to(moved, target_is_directory=True)
    with pytest.raises(ValueError, match="ordinary backup directories"):
        retained.inspect()
    assert retained.calls == []


def test_record_replacement_during_external_validation_is_detected(retained, monkeypatch):
    original = evidence.validate_recovery_inputs
    def mutate(*args):
        retained.record_path.write_text(retained.record_path.read_text() + " ")
        return original(*args)
    monkeypatch.setattr(evidence, "validate_recovery_inputs", mutate)
    with pytest.raises(ValueError, match="changed during owner verification"):
        retained.inspect()


def test_close_failure_preserves_primary_error_and_closes_real_descriptor(retained, monkeypatch):
    real_read, real_close = os.read, os.close
    descriptors = []
    def truncated(fd, count):
        descriptors.append(fd)
        return b""
    def close_with_diagnostic(fd):
        real_close(fd)
        raise OSError("explicit close diagnostic")
    with monkeypatch.context() as patch:
        patch.setattr(evidence.os, "read", truncated)
        patch.setattr(evidence.os, "close", close_with_diagnostic)
        with pytest.raises(ValueError) as error:
            evidence._read_regular(retained.record_path, 65536)
    assert "truncated" in str(error.value) and "explicit close diagnostic" in str(error.value)
    assert real_read is os.read
    with pytest.raises(OSError):
        os.fstat(descriptors[0])


def test_no_subprocess_or_network_operation_is_part_of_offline_inspection(retained, monkeypatch):
    import socket
    import subprocess
    def forbidden(*args, **kwargs):
        pytest.fail("offline evidence inspection attempted external operation")
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    assert retained.inspect().device_contact == "none"


def test_foreign_expected_source_never_falls_back_to_lux_record(retained):
    with pytest.raises(ValueError, match="exact LuxOS source"):
        evidence.inspect_am2_unit_layout_evidence(retained.record_path, artifact_dir=retained.backup,
            capsule_path=retained.capsule, expected_target=retained.target,
            expected_source="braiins-dual-ubi-mtd7-mtd8")
    assert retained.calls == []


def test_no_raw_private_configuration_or_environment_is_in_result(retained):
    result = retained.inspect().to_dict()
    assert "observation" not in result and "private_key" not in result and "environment" not in result
    assert result["remote_readback_authenticated"] is False


@pytest.mark.parametrize("flag", ["global_dialect_proven", "current_unit_verified",
    "remote_readback_authenticated", "authorizes_execution", "persistent_write_authorized"])
def test_report_constructor_and_replace_cannot_claim_freshness_or_write_authority(retained, flag):
    report = retained.inspect()
    arguments = {"board_target": report.board_target, "source_layout": report.source_layout,
                 "mac": report.mac, "boot_id": report.boot_id, "capsule_sha256": report.capsule_sha256,
                 "backup_manifest_sha256": report.backup_manifest_sha256, "input_rows": report.input_rows}
    with pytest.raises(TypeError):
        evidence.Am2UnitLayoutEvidenceReport(**arguments, **{flag: True})
    with pytest.raises((ValueError, TypeError)):
        replace(report, **{flag: True})
    assert getattr(report, flag) is False


def test_verification_scope_does_not_claim_all_backup_files_held_to_final_return(retained):
    report = retained.inspect().to_dict()
    assert "at its validation point" in report["backup_verification_scope"]
    assert "not all ten" in report["backup_verification_scope"]
    assert "not a separate" in report["capsule_verification_scope"]
    assert "CRC/HWID" in report["environment_history_scope"]


def test_regular_to_fifo_swap_is_nonblocking_refused_and_descriptor_closed(tmp_path, monkeypatch):
    # Assert the flag BEFORE real open: a regression fails without blocking on FIFO.
    path = tmp_path / "ordinary-before-open.json"
    path.write_bytes(b"public ordinary fixture")
    real_open, real_close = os.open, os.close
    opened, closed = [], []

    def swap_then_open(actual_path, flags, *args, **kwargs):
        assert Path(actual_path) == path
        path.unlink()
        os.mkfifo(path, 0o600)
        assert flags & os.O_NONBLOCK, "bounded input admission must not block on FIFO swap"
        fd = real_open(actual_path, flags, *args, **kwargs)
        opened.append(fd)
        return fd

    def record_close(fd):
        closed.append(fd)
        real_close(fd)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(evidence.os, "open", swap_then_open)
            patch.setattr(evidence.os, "close", record_close)
            with pytest.raises(evidence.Am2UnitLayoutEvidenceError, match="input changed while opening"):
                evidence._read_regular(path, 65536)
        assert len(opened) == 1 and closed == opened
        with pytest.raises(OSError) as error:
            os.fstat(opened[0])
        assert error.value.errno == 9
    except BaseException as primary:
        try:
            path.unlink()
        except BaseException as cleanup:
            raise AssertionError({"primary": repr(primary), "cleanup": repr(cleanup)}) from primary
        raise
    else:
        path.unlink()  # Exact owned fixture only, after real FD-closed assertions.
