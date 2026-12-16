# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Standalone-wheel boundary tests for the exact S19k backup-only bundle."""

from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import zlib

import pytest

from dcent_toolbox.cli.commands import s19k_aml_first_install as cli
from dcent_toolbox.core import s19k_aml_backup as backup
from dcent_toolbox.core import s19k_aml_first_install as sfi


def _known_hosts(tmp_path: Path) -> Path:
    path = tmp_path / "known_hosts"
    path.write_text("192.0.2.19 ssh-ed25519 AAAATEST\n", encoding="ascii")
    return path


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _env_image(body: bytes) -> bytes:
    return (zlib.crc32(body) & 0xFFFFFFFF).to_bytes(4, "little") + body


def _write_ledger(path: Path, values: dict[str, str]) -> None:
    path.write_text(
        "".join(f"{key}={value}\n" for key, value in values.items()),
        encoding="ascii",
    )


def _replace_ledger_value(path: Path, key: str, value: str) -> None:
    values = backup._unique_ledger(path, path.name)
    values[key] = value
    _write_ledger(path, values)


def _refresh_full_rescue_binding(artifact: Path) -> None:
    _replace_ledger_value(
        artifact / "BACKUP_LEDGER.txt",
        "full_rescue_ledger_sha256",
        backup._sha256_file(artifact / "FULL_RESCUE_LEDGER.txt"),
    )


@pytest.fixture()
def capture_candidate(tmp_path: Path, monkeypatch) -> Path:
    """Small but structurally exact capture; avoids 250 MiB test fixtures."""

    specs = (
        backup._RescuePartitionSpec(0, "bootloader", 8, "mtd0_bootloader.padbad.bin"),
        backup._RescuePartitionSpec(1, "tpl", 8, "mtd1_tpl.padbad.bin"),
        backup._RescuePartitionSpec(
            2, "stock_system", 8, "mtd2_stock_system.padbad.bin"
        ),
        backup._RescuePartitionSpec(
            3, "stock_config", 8, "mtd3_stock_config.padbad.bin"
        ),
        backup._RescuePartitionSpec(4, "overlay", 8, "mtd4_overlay.padbad.bin"),
        backup._RescuePartitionSpec(5, "system", 32, "mtd5_pre_install.bin"),
    )
    geo = replace(
        sfi.S19K_AML_GEOMETRY,
        proc_mtd_names=tuple(part.name for part in specs),
        proc_mtd_sizes=tuple(part.size for part in specs),
        mtd5_base=0,
        mtd5_len=32,
        rootfs_local_offset=24,
        rootfs_window=8,
        rootfs_erase_count=1,
        eraseblock_size=8,
        erase_size=8,
        write_size=1,
        recovery_flag_global=16,
        recovery_flag_local_offset=16,
        nandrecovery_env_global=8,
        nandrecovery_env_local_offset=8,
        nandrecovery_env_len=8,
        nand_env_len=8,
    )
    monkeypatch.setattr(backup, "_RESCUE_PARTITIONS", specs)
    monkeypatch.setattr(sfi, "S19K_AML_GEOMETRY", geo)

    artifact = tmp_path / "capture"
    artifact.mkdir()
    nand_env = _env_image(b"NENV")
    nandrecovery = _env_image(b"RECV")
    flag = b"\x02" + b"\xff" * 7
    candidate = b"\x01" + flag[1:]
    mtd5 = bytearray(b"M" * geo.mtd5_len)
    mtd5[geo.nandrecovery_env_local_offset : geo.nandrecovery_env_local_offset + 8] = (
        nandrecovery
    )
    mtd5[geo.recovery_flag_local_offset : geo.recovery_flag_local_offset + 8] = flag
    binary_values = {
        "nand_env.bak": nand_env,
        "nandrecovery_env.bin": nandrecovery,
        "mtd5_pre_install.bin": bytes(mtd5),
        "recovery_flag_eb.bin": flag,
        "recovery_flag_eb.0x01.bin": candidate,
        "mtd0_bootloader.padbad.bin": b"0" * 8,
        "mtd1_tpl.padbad.bin": b"1" * 8,
        "mtd2_stock_system.padbad.bin": b"2" * 8,
        "mtd3_stock_config.padbad.bin": b"3" * 8,
        "mtd4_overlay.padbad.bin": b"4" * 8,
    }
    for name, data in binary_values.items():
        (artifact / name).write_bytes(data)
    identity = b"MODEL=Antminer S19k Pro\nPCB=C81\nSOC=A113D\n"
    dmesg = b"nand boot transcript\n"
    proc_mtd = backup._expected_proc_mtd_bytes()
    (artifact / "identity_tuple_pre.txt").write_bytes(identity)
    (artifact / "nand_boot_dmesg.txt").write_bytes(dmesg)
    (artifact / "proc_mtd.txt").write_bytes(proc_mtd)
    for name in (
        "RECOVER_TO_STOCK_PLAN.txt",
        "RECOVER_EXECUTE_REFUSE.txt",
        "RECOVER_WALK.txt",
        "INSTALL_COMMIT_PLAN.txt",
        "INSTALL_COMMIT_WALK.txt",
    ):
        (artifact / name).write_text("clear_for_flash=false\n", encoding="ascii")

    rescue = {
        "schema": "dcentos.s19k-aml-full-logical-rescue/v1",
        "capture": "read-only",
        "execute": "false",
        "clear_for_flash": "false",
        "platform_observation": "am3-aml-s19k",
        "identity_disposition": "tuple-proven-s19kpro",
        "package_target": "am3-s19k",
        "partition_count": "6",
        "proc_mtd": "proc_mtd.txt",
        "proc_mtd_sha256": _sha(proc_mtd),
        "identity_proof": "identity_tuple_pre.txt",
        "identity_proof_sha256": _sha(identity),
        "logical_data": "padbad",
        "oob": "omitted",
        "duplicate_streams": "true",
        "bad_block_counts": "stable-per-partition",
        "bad_block_positions": "not-proven-by-count-only-sysfs",
        "nand_boot_dmesg": "nand_boot_dmesg.txt",
        "nand_boot_dmesg_sha256": _sha(dmesg),
        "raw_linux_restore": "false",
        "padbad_nandwrite_replay": "false",
        "physical_full_device_replay": "false",
        "unit_specific_config_included": "true",
        "sensitive_unit_data": "true",
        "artifact_permissions": "0700-dir+0600-files",
        "offhost_encrypted_copy_required": "true",
    }
    for part in specs:
        data = binary_values[part.filename]
        rescue[f"mtd{part.index}"] = (
            f"{part.name},{len(data)},{_sha(data)},padbad,omitoob,"
            "duplicate-match,badblocks=0,locked_pages=none"
        )
    _write_ledger(artifact / "FULL_RESCUE_LEDGER.txt", rescue)
    full_rescue_sha = backup._sha256_file(artifact / "FULL_RESCUE_LEDGER.txt")
    backup_ledger = {
        "schema": "dcentos.amlogic-backup/v1",
        "board_target": "",
        "board_target_source": "package",
        "board_target_package": "am3-s19k",
        "identity_proof_schema": "dcentos.amlogic-identity-tuple/v1",
        "identity_proof_variant": "s19kpro",
        "identity_proof_file": "identity_tuple_pre.txt",
        "identity_proof_sha256": _sha(identity),
        "identity_proof_receipt": "model/SoC/PCB tuple admitted",
        "clear_for_flash": "false",
        "gpio437_value": "unexported",
        "fw_printenv_present": "false",
        "nand_env": "nand_env.bak",
        "mtd5_window": "mtd5_pre_install.bin",
        "nandrecovery_env": "nandrecovery_env.bin",
        "nandrecovery_env_local": "0x00000008",
        "nandrecovery_env_sha256": _sha(nandrecovery),
        "nandrecovery_env_crc_ok": "true",
        "nand_env_crc_ok": "true",
        "nand_env_bak_is_not_nandrecovery_env": "true",
        "nand_env_len": str(len(nand_env)),
        "mtd5_len": str(len(mtd5)),
        "mtd5_dump_bad_blocks": "padbad",
        "mtd5_dump_oob": "omitted",
        "mtd5_duplicate_read": "true",
        "mtd5_bad_block_count_before": "0",
        "mtd5_bad_block_count_after": "0",
        "mtd5_restore_bad_block_policy": "zero-only-admitted",
        "nand_env_sha256": _sha(nand_env),
        "mtd5_sha256": _sha(bytes(mtd5)),
        "backup_scope": "narrow-install-rollback-nand_env+mtd5",
        "complete_stock_byte_restore": "false",
        "full_logical_six_mtd_capture": "true",
        "factory_full_erase_capture_complete": "false",
        "factory_full_erase_backup_ready": "false",
        "factory_full_erase_backup_ready_blockers": "physical-replay-not-proven",
        "full_rescue_ledger": "FULL_RESCUE_LEDGER.txt",
        "full_rescue_ledger_sha256": full_rescue_sha,
        "recovery_flag_eraseblock": "recovery_flag_eb.bin",
        "recovery_flag_eraseblock_sha256": _sha(flag),
        "recovery_flag_eraseblock_byte0": "0x02",
        "recovery_flag_eraseblock_tail_sha256": _sha(flag[1:]),
        "recovery_flag_eraseblock_exclusive": "true",
        "fw_setenv_present": "false",
        "backup_tools_ok": "true",
        "flash_tools_ok": "false",
        "braiins_success_is_not_stock_go": "true",
        "l3_hint": "backup only",
        "proc_mtd": proc_mtd.decode("ascii").replace("\n", "|"),
        "mtd5_name": "system",
        "nandrootfs_global": "0x00000018",
        "recovery_flag_global": "0x00000010",
        "recovery_flag_local": "0x00000010",
        "rootfs_local": "0x00000018",
        "computed_mtd5_base": "0x00000000",
        "computed_rootfs_local": "0x00000018",
        "computed_flag_local": "0x00000010",
    }
    assert set(backup_ledger) == backup._BACKUP_LEDGER_KEYS
    assert set(rescue) == backup._FULL_RESCUE_LEDGER_KEYS
    _write_ledger(artifact / "BACKUP_LEDGER.txt", backup_ledger)
    return artifact


def test_packaged_backup_bundle_is_byte_exact_to_canonical_dcentos() -> None:
    bundle = backup.verify_packaged_s19k_backup_bundle()
    dcentos = Path(__file__).resolve().parents[2] / "dcentos" / "scripts"
    for relative, expected_bytes, expected_sha256 in backup.BACKUP_BUNDLE_MEMBERS:
        packaged = bundle / relative
        canonical = dcentos / relative
        assert packaged.read_bytes() == canonical.read_bytes()
        assert packaged.stat().st_size == expected_bytes
        assert backup._sha256_file(packaged) == expected_sha256
    assert sum(item[1] for item in backup.BACKUP_BUNDLE_MEMBERS) == 149288


def test_backup_plan_locks_exact_variant_and_backup_only_argv(tmp_path: Path) -> None:
    artifact_dir = tmp_path / "new-backup"
    plan = backup.build_s19k_backup_capture_plan(
        "192.0.2.19", artifact_dir, _known_hosts(tmp_path)
    )

    assert plan.target == "192.0.2.19"
    assert plan.artifact_dir == str(artifact_dir.absolute())
    assert Path(plan.command[1]).parts[-2:] == (
        "_s19k_backup",
        "install_amlogic_persistent.sh",
    )
    assert plan.command[2:] == (
        "192.0.2.19",
        "--artifact-dir",
        str(artifact_dir.absolute()),
        "--known-hosts",
        str((tmp_path / "known_hosts").resolve()),
        "--variant",
        "s19kpro",
        "--backup-only",
    )
    assert "--firmware" not in plan.command
    assert "--yes" not in plan.command
    assert plan.clear_for_flash is False
    assert plan.nand_write_authorized is False
    assert plan.creates_independent_recovery_receipt is False
    assert plan.executor_admitted is False
    assert plan.accept_braiins_model_soc_identity is False


def test_backup_plan_braiins_override_is_explicit_opt_in_only(tmp_path: Path) -> None:
    artifact_dir = tmp_path / "braiins-backup"
    plan = backup.build_s19k_backup_capture_plan(
        "192.0.2.19",
        artifact_dir,
        _known_hosts(tmp_path),
        accept_braiins_model_soc_identity=True,
    )

    assert plan.accept_braiins_model_soc_identity is True
    assert plan.command[-1] == "--accept-braiins-model-soc-identity"
    assert plan.command.count("--backup-only") == 1
    assert plan.clear_for_flash is False
    assert plan.nand_write_authorized is False


@pytest.mark.parametrize("target", ["miner.local", "192.0.2.19,192.0.2.20", "::1"])
def test_backup_plan_refuses_non_exact_ipv4_before_contact(tmp_path: Path, target: str) -> None:
    with pytest.raises(backup.S19kBackupCaptureError, match="exact IPv4"):
        backup.build_s19k_backup_capture_plan(
            target, tmp_path / "new-backup", _known_hosts(tmp_path)
        )


def test_backup_plan_refuses_existing_artifact_dir_before_contact(tmp_path: Path) -> None:
    artifact_dir = tmp_path / "existing"
    artifact_dir.mkdir()
    with pytest.raises(backup.S19kBackupCaptureError, match="must not already exist"):
        backup.build_s19k_backup_capture_plan(
            "192.0.2.19", artifact_dir, _known_hosts(tmp_path)
        )


def test_bundle_tamper_is_refused_before_contact(tmp_path: Path, monkeypatch) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "member.sh").write_bytes(b"X")
    monkeypatch.setattr(backup, "_package_root", lambda: bundle)
    monkeypatch.setattr(
        backup,
        "BACKUP_BUNDLE_MEMBERS",
        (("member.sh", 1, "0" * 64),),
    )
    with pytest.raises(backup.S19kBackupCaptureError, match="identity mismatch"):
        backup.verify_packaged_s19k_backup_bundle()


def test_execute_requires_explicit_read_only_authority_without_subprocess(
    tmp_path: Path, monkeypatch
) -> None:
    plan = backup.build_s19k_backup_capture_plan(
        "192.0.2.19", tmp_path / "new-backup", _known_hosts(tmp_path)
    )

    def forbidden(*_args, **_kwargs):
        raise AssertionError("subprocess must stay unreachable")

    monkeypatch.setattr(backup.subprocess, "run", forbidden)
    with pytest.raises(backup.S19kBackupCaptureError, match="explicit read-only"):
        backup.execute_s19k_backup_capture(plan)


def test_execute_uses_no_shell_locked_argv_and_never_claims_executor_admission(
    tmp_path: Path, monkeypatch
) -> None:
    binaries = {"bash": str(tmp_path / "bash"), "ssh": str(tmp_path / "ssh")}
    monkeypatch.setattr(backup.shutil, "which", lambda name: binaries.get(name))
    monkeypatch.setenv("TEST_S19K_PASSWORD", "secret-not-on-argv")
    for name in backup._UNSAFE_CHILD_ENV:
        monkeypatch.setenv(name, f"poison-{name}")
    monkeypatch.setenv("BASH_FUNC_evil%%", "() { exit 0; }")
    artifact_dir = tmp_path / "new-backup"
    plan = backup.build_s19k_backup_capture_plan(
        "192.0.2.19",
        artifact_dir,
        _known_hosts(tmp_path),
        password_env="TEST_S19K_PASSWORD",
    )
    observed: dict[str, object] = {}

    def fake_run(argv, **kwargs):
        observed["argv"] = argv
        observed["kwargs"] = kwargs
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(backup.subprocess, "run", fake_run)
    monkeypatch.setattr(
        backup,
        "_admit_capture_candidate",
        lambda path: {
            "identity_proof_sha256": "1" * 64,
            "backup_ledger_sha256": "2" * 64,
        },
    )

    result = backup.execute_s19k_backup_capture(
        plan, authorize_read_only_backup=True
    )

    assert observed["argv"] == list(plan.command)
    kwargs = observed["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["check"] is False
    assert kwargs["shell"] is False
    assert kwargs["env"]["DCENT_PASSWORD"] == "secret-not-on-argv"
    assert "TEST_S19K_PASSWORD" not in kwargs["env"]
    assert all(name not in kwargs["env"] for name in backup._UNSAFE_CHILD_ENV)
    assert not any(name.startswith("BASH_FUNC_") for name in kwargs["env"])
    assert "secret-not-on-argv" not in plan.command
    assert result["state"] == "executor_physical_backup_candidate"
    assert result["clear_for_flash"] is False
    assert result["nand_write_authorized"] is False
    assert result["independent_stock_recovery_receipt_present"] is False
    assert result["executor_admitted"] is False


def test_capture_admission_rejects_any_synthesized_or_imported_recovery_receipt(
    tmp_path: Path,
) -> None:
    artifact_dir = tmp_path / "capture"
    artifact_dir.mkdir()
    (artifact_dir / "stock-recovery-verification.json").write_text("{}", encoding="ascii")
    with pytest.raises(backup.S19kBackupCaptureError, match="must not create or import"):
        backup._admit_capture_candidate(artifact_dir)


def test_capture_candidate_exact_joins_every_partition_and_ledger(
    capture_candidate: Path,
) -> None:
    admitted = backup._admit_capture_candidate(capture_candidate)
    receipts = admitted["partition_receipts"]
    assert isinstance(receipts, dict)
    assert tuple(receipts) == tuple(f"mtd{index}" for index in range(6))
    assert receipts["mtd5"]["sha256"] == admitted["mtd5_backup_sha256"]
    assert receipts["mtd5"]["bad_blocks"] == 0


@pytest.mark.parametrize(
    ("field_index", "replacement", "message"),
    (
        (1, "08", "leading zero"),
        (2, "g" * 64, "not lowercase SHA-256"),
        (3, "raw", "capture semantics"),
        (6, "badblocks=unknown", "canonical unsigned integer"),
    ),
)
def test_full_rescue_row_malformed_fields_are_refused_even_if_outer_hash_is_rebound(
    capture_candidate: Path,
    field_index: int,
    replacement: str,
    message: str,
) -> None:
    ledger_path = capture_candidate / "FULL_RESCUE_LEDGER.txt"
    ledger = backup._unique_ledger(ledger_path, ledger_path.name)
    fields = ledger["mtd0"].split(",")
    fields[field_index] = replacement
    ledger["mtd0"] = ",".join(fields)
    _write_ledger(ledger_path, ledger)
    _refresh_full_rescue_binding(capture_candidate)
    with pytest.raises(backup.S19kBackupCaptureError, match=message):
        backup._admit_capture_candidate(capture_candidate)


def test_full_rescue_row_extra_field_is_refused_even_if_outer_hash_is_rebound(
    capture_candidate: Path,
) -> None:
    ledger_path = capture_candidate / "FULL_RESCUE_LEDGER.txt"
    ledger = backup._unique_ledger(ledger_path, ledger_path.name)
    ledger["mtd0"] += ",extra"
    _write_ledger(ledger_path, ledger)
    _refresh_full_rescue_binding(capture_candidate)
    with pytest.raises(backup.S19kBackupCaptureError, match="row grammar"):
        backup._admit_capture_candidate(capture_candidate)


def test_partition_file_tamper_is_refused(capture_candidate: Path) -> None:
    (capture_candidate / "mtd3_stock_config.padbad.bin").write_bytes(b"X" * 8)
    with pytest.raises(backup.S19kBackupCaptureError, match="mtd3 sha256 differs"):
        backup._admit_capture_candidate(capture_candidate)


@pytest.mark.parametrize(
    ("filename", "replacement", "message"),
    (
        ("proc_mtd.txt", b"X", "proc_mtd.txt"),
        ("nand_boot_dmesg.txt", b"tampered dmesg\n", "does not bind NAND dmesg"),
        ("identity_tuple_pre.txt", b"tampered identity\n", "identity_tuple_pre.txt"),
    ),
)
def test_bound_metadata_leaf_tamper_is_refused(
    capture_candidate: Path,
    filename: str,
    replacement: bytes,
    message: str,
) -> None:
    path = capture_candidate / filename
    if filename == "proc_mtd.txt":
        data = bytearray(path.read_bytes())
        data[-2] = ord("X")
        path.write_bytes(data)
    else:
        path.write_bytes(replacement)
    with pytest.raises(backup.S19kBackupCaptureError, match=message):
        backup._admit_capture_candidate(capture_candidate)


@pytest.mark.parametrize(
    "field",
    (
        "nand_env_sha256",
        "mtd5_sha256",
        "nandrecovery_env_sha256",
        "recovery_flag_eraseblock_sha256",
        "full_rescue_ledger_sha256",
    ),
)
def test_backup_ledger_digest_splice_is_refused(
    capture_candidate: Path, field: str
) -> None:
    _replace_ledger_value(capture_candidate / "BACKUP_LEDGER.txt", field, "0" * 64)
    with pytest.raises(backup.S19kBackupCaptureError, match=field):
        backup._admit_capture_candidate(capture_candidate)


@pytest.mark.parametrize(
    ("field", "replacement", "message"),
    (
        ("nand_env_len", "08", "leading zero"),
        ("mtd5_len", "31", "differs from file bytes"),
        ("mtd5_bad_block_count_after", "unknown", "canonical unsigned integer"),
    ),
)
def test_backup_ledger_malformed_numeric_fields_are_refused(
    capture_candidate: Path,
    field: str,
    replacement: str,
    message: str,
) -> None:
    _replace_ledger_value(capture_candidate / "BACKUP_LEDGER.txt", field, replacement)
    with pytest.raises(backup.S19kBackupCaptureError, match=message):
        backup._admit_capture_candidate(capture_candidate)


def test_crc_valid_nandrecovery_splice_is_refused_by_mtd5_window_join(
    capture_candidate: Path,
) -> None:
    replacement = _env_image(b"ALT!")
    (capture_candidate / "nandrecovery_env.bin").write_bytes(replacement)
    _replace_ledger_value(
        capture_candidate / "BACKUP_LEDGER.txt",
        "nandrecovery_env_sha256",
        _sha(replacement),
    )
    with pytest.raises(backup.S19kBackupCaptureError, match="differs from its mtd5 window"):
        backup._admit_capture_candidate(capture_candidate)


def test_mtd5_flag_window_splice_is_refused_after_all_hashes_are_rebound(
    capture_candidate: Path,
) -> None:
    mtd5_path = capture_candidate / "mtd5_pre_install.bin"
    mtd5 = bytearray(mtd5_path.read_bytes())
    mtd5[17] = 0xFE
    mtd5_path.write_bytes(mtd5)
    _replace_ledger_value(
        capture_candidate / "BACKUP_LEDGER.txt", "mtd5_sha256", _sha(bytes(mtd5))
    )
    rescue_path = capture_candidate / "FULL_RESCUE_LEDGER.txt"
    rescue = backup._unique_ledger(rescue_path, rescue_path.name)
    fields = rescue["mtd5"].split(",")
    fields[2] = _sha(bytes(mtd5))
    rescue["mtd5"] = ",".join(fields)
    _write_ledger(rescue_path, rescue)
    _refresh_full_rescue_binding(capture_candidate)
    with pytest.raises(backup.S19kBackupCaptureError, match="differs from its mtd5 window"):
        backup._admit_capture_candidate(capture_candidate)


def test_mtd5_row_badblock_count_must_join_backup_ledger(
    capture_candidate: Path,
) -> None:
    rescue_path = capture_candidate / "FULL_RESCUE_LEDGER.txt"
    rescue = backup._unique_ledger(rescue_path, rescue_path.name)
    fields = rescue["mtd5"].split(",")
    fields[6] = "badblocks=1"
    rescue["mtd5"] = ",".join(fields)
    _write_ledger(rescue_path, rescue)
    _refresh_full_rescue_binding(capture_candidate)
    with pytest.raises(backup.S19kBackupCaptureError, match="mtd5 row does not join"):
        backup._admit_capture_candidate(capture_candidate)


def test_cli_backup_defaults_to_zero_contact_refusal(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    def forbidden(*_args, **_kwargs):
        raise AssertionError("subprocess must stay unreachable")

    monkeypatch.setattr(backup.subprocess, "run", forbidden)
    args = argparse.Namespace(
        mode="backup",
        target="192.0.2.19",
        artifact_dir=str(tmp_path / "new-backup"),
        known_hosts=str(_known_hosts(tmp_path)),
        password_env="DCENT_S19K_SSH_PASSWORD",
        execute_read_only_backup=False,
        output_format="json",
    )
    assert cli.run(args) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "refused_missing_read_only_backup_authority"
    assert payload["device_contact"] == "none (plan only)"
    assert payload["clear_for_flash"] is False
    assert payload["executor_admitted"] is False


def test_cli_parser_exposes_only_explicit_backup_execution_flag() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    cli.register(subparsers)
    args = parser.parse_args(
        [
            "s19k-aml-first-install",
            "backup",
            "192.0.2.19",
            "--artifact-dir",
            "new-backup",
            "--known-hosts",
            "known_hosts",
        ]
    )
    assert args.mode == "backup"
    assert args.target == "192.0.2.19"
    assert args.execute_read_only_backup is False
    assert not hasattr(args, "firmware")
    assert not hasattr(args, "yes")


def test_first_install_plan_uses_wheel_command_without_restore_claim() -> None:
    plan = sfi.plan_s19k_aml_first_install(
        "am3-s19kpro", sfi.SOURCE_BRAIINS_AML_S19K
    )
    stage = plan.stages[3]
    assert stage.order == 4
    assert stage.name == "physical backup capture + dry-run rollback walk"
    assert stage.plan_command.startswith("dcent s19k-aml-first-install backup ")
    assert "projects/dcentos" not in stage.plan_command
    assert "--execute-read-only-backup" in stage.plan_command
    assert "physical backup candidate only" in stage.gate
    assert "independently witnessed stock-recovery rehearsal receipt" in stage.gate
