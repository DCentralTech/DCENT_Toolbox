# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Unit & offline transaction tests for the 7-MTD Amlogic nvdata UBIFS installer,
pre-install backup (`mtd0..mtd5` + `/dev/nand_env` + UBIFS metadata), and stock revert.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import amlogic_7mtd_install as m7
from dcent_toolbox.core.amlogic_window_geometry import SEVEN_MTD_ROWS, SIX_MTD_ROWS
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.unlocks import firmware_backup as fb

PROC_MTD_7MTD = "dev:    size   erasesize  name\n" + "\n".join(
    f'mtd{i}: {sz:08x} 00020000 "{name}"' for i, (name, sz) in enumerate(SEVEN_MTD_ROWS)
) + "\n"

PROC_MTD_6MTD = "dev:    size   erasesize  name\n" + "\n".join(
    f'mtd{i}: {sz:08x} 00020000 "{name}"' for i, (name, sz) in enumerate(SIX_MTD_ROWS)
) + "\n"

INSTALL_7MTD_SH = (
    Path(__file__).resolve().parents[1]
    / "src/dcent_toolbox/_s19k_backup/install_amlogic_7mtd_nvdata.sh"
)


def _make_verified_7mtd_backup_dir(
    artifact_dir: Path,
    *,
    mac: str = "02:00:00:00:77:01",
    board_target: str = "am3-s19jproplus",
    stock_bootcmd: str = "run storeboot",
) -> Path:
    """Create a synthetic yet fully schema/CRC/SHA-valid 7-MTD pre-install backup."""
    mtd_dir = artifact_dir / "mtd_backup"
    mtd_dir.mkdir(parents=True, exist_ok=True)
    partitions = []
    for idx, (name, declared_size) in enumerate(SEVEN_MTD_ROWS[:6]):
        fname = f"mtd{idx}_{name}.padbad.bin"
        fpath = mtd_dir / fname
        # Write exact declared size using sparse fill (fast, deterministic SHA-256).
        with fpath.open("wb") as fh:
            fh.write(f"mtd{idx}-{name}".encode())
            fh.seek(declared_size - 1)
            fh.write(b"\xff")
        partitions.append(
            {
                "dev": f"/dev/mtd{idx}",
                "name": name,
                "path": f"mtd_backup/{fname}",
                "declared_size": declared_size,
                "size_bytes": declared_size,
                "sha256": m7._sha256_file(fpath),
                "ok": True,
            }
        )

    env_blob = m7.encode_nand_env_blob(
        {"bootdelay": "1", "baudrate": "115200", "bootcmd": stock_bootcmd}
    )
    env_path = artifact_dir / "nand_env.bak"
    env_path.write_bytes(env_blob)

    manifest = {
        "schema_version": m7.AML_7MTD_BACKUP_SCHEMA_VERSION,
        "kind": m7.AML_7MTD_BACKUP_KIND,
        "layout": "7mtd",
        "readback_verified": True,
        "miner": {
            "miner_ip": "192.0.2.77",
            "model": "Antminer S19j Pro+",
            "mac": mac,
            "firmware": "stock",
            "firmware_version": "2023",
            "board_target": board_target,
        },
        "partitions": partitions,
        "nand_env": {
            "dev": m7.AML_7MTD_NAND_ENV_DEV,
            "path": "nand_env.bak",
            "size_bytes": m7.AML_7MTD_NAND_ENV_LEN,
            "crc32_ok": True,
            "sha256": hashlib.sha256(env_blob).hexdigest(),
            "stock_bootcmd": stock_bootcmd,
        },
        "ubifs_metadata": {
            "mtd_num": "6",
            "volumes_count": "1",
            "ro_mode": "0",
            "min_io_size": 2048,
            "leb_size": 126976,
            "volume_name": "nvdada_log",
            "volume_type": "dynamic",
            "corrupted": 0,
            "reserved_ebs": 1400,
        },
    }
    (artifact_dir / m7.AML_7MTD_BACKUP_MANIFEST_NAME).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return artifact_dir


def _make_legacy_uimage(body: bytes, *, img_type: int, comp: int, name: bytes = b"dcent-test") -> bytes:
    hdr_wo_hcrc = struct.pack(
        ">7I4B32s",
        0x27051956,
        0,
        1700000000,
        len(body),
        0,
        0,
        zlib.crc32(body) & 0xFFFFFFFF,
        5,
        22,
        img_type,
        comp,
        name.ljust(32, b"\x00")[:32],
    )
    hcrc = zlib.crc32(hdr_wo_hcrc) & 0xFFFFFFFF
    return hdr_wo_hcrc[:4] + struct.pack(">I", hcrc) + hdr_wo_hcrc[8:] + body


def _make_uboot_script_uimage(script_text: str) -> bytes:
    raw = script_text.encode("ascii")
    body = struct.pack(">II", len(raw), 0) + raw
    return _make_legacy_uimage(body, img_type=6, comp=0, name=b"dcent-7mtd-ubifs")


def _make_valid_fdt(size: int = 4096) -> bytes:
    return struct.pack(">II", 0xD00DFEED, size) + b"\x00" * (size - 8)


def _make_signed_local_bundle(
    bundle_dir: Path,
    *,
    board_target: str = "am3-s19jproplus",
    version: str = "0.11.0",
    manifest_sha256: str = "a" * 64,
    copy_directory: str = m7.AML_7MTD_SLOT_AGNOSTIC_COPY_DIR,
    priv_key: Ed25519PrivateKey | None = None,
) -> tuple[Path, bytes, Ed25519PrivateKey]:
    priv = priv_key or Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    bundle_dir.mkdir(parents=True, exist_ok=True)
    kernel = (b"\x00" * 56) + b"ARM\x64" + b"\x11" * 4096
    ramdisk = _make_legacy_uimage(b"\x1f\x8b" + b"\x22" * 4096, img_type=3, comp=1, name=b"dcent-ramdisk")
    dtb = _make_valid_fdt(4096)
    guard = b"\xaa\x55\x11\x22" * 256
    script_text = (
        "ubifsumount\n"
        "ubi part nvdata && ubifsmount ubi0:nvdada_log && "
        f"ubifsload 0x1080000 {copy_directory}/Image 0x1000000 && "
        f"ubifsload 0x6000000 {copy_directory}/ramdisk.uimage 0x1000000 && "
        f"ubifsload 0x56a2000 {copy_directory}/final.dtb 0x10000 && "
        f"ubifsload 0x7800000 {copy_directory}/boot-guard.bin 0x10000 && "
        "go 0x7800000 && booti 0x1080000 0x6000000 0x56a2000\n"
    )
    boot_scr = _make_uboot_script_uimage(script_text)

    nb = {
        "schema": "dcentos.classic-native-boot/v1",
        "board_target": board_target,
        "authenticated_manifest_sha256": manifest_sha256,
        "copy_directory": copy_directory,
        "source_package_signature_verified": True,
        "boot_selector_changed": False,
        "vendor_data_reformatted": False,
        "version": version,
        "guard_crc32": f"{zlib.crc32(guard) & 0xFFFFFFFF:08x}",
        "members": {
            "Image": {"bytes": len(kernel), "sha256": hashlib.sha256(kernel).hexdigest()},
            "ramdisk.uimage": {"bytes": len(ramdisk), "sha256": hashlib.sha256(ramdisk).hexdigest()},
            "final.dtb": {"bytes": len(dtb), "sha256": hashlib.sha256(dtb).hexdigest()},
            "boot-guard.bin": {"bytes": len(guard), "sha256": hashlib.sha256(guard).hexdigest()},
        },
        "scripts": {
            "ubifs": {"bytes": len(boot_scr), "sha256": hashlib.sha256(boot_scr).hexdigest()},
        },
    }
    nb_bytes = (json.dumps(nb, indent=2, sort_keys=True) + "\n").encode("utf-8")
    nb_sig = priv.sign(nb_bytes)
    payloads = {
        "Image": kernel,
        "ramdisk.uimage": ramdisk,
        "final.dtb": dtb,
        "boot-guard.bin": guard,
        "boot-ubifs.scr": boot_scr,
        "NATIVE_BOOT.json": nb_bytes,
        "NATIVE_BOOT.sig": nb_sig,
    }
    for name, body in payloads.items():
        (bundle_dir / name).write_bytes(body)
    return bundle_dir, pub_pem, priv


def test_mutual_exclusion_6mtd_vs_7mtd_and_raw_mtd_write_refusal() -> None:
    assert m7.classify_mtd_layout(PROC_MTD_7MTD) == "7mtd"
    assert m7.classify_mtd_layout(PROC_MTD_6MTD) == "6mtd"
    assert m7.classify_mtd_layout("") == "unknown"

    m7.require_seven_mtd_layout(PROC_MTD_7MTD)
    m7.require_six_mtd_layout(PROC_MTD_6MTD)

    with pytest.raises(m7.Aml7MtdError, match="6-MTD"):
        m7.require_seven_mtd_layout(PROC_MTD_6MTD)
    with pytest.raises(m7.Aml7MtdError, match="7-MTD"):
        m7.require_six_mtd_layout(PROC_MTD_7MTD)

    for idx in range(7):
        with pytest.raises(m7.Aml7MtdError):
            m7.guard_no_raw_mtd_write(f"/dev/mtd{idx}")


@pytest.mark.parametrize(
    ("target", "platform"),
    [
        ("am3-s19jpro-aml", "am3-aml-s19jpro"),
        ("am3-s19jproa", "am3-aml-s19jproa"),
        ("am3-s19jproplus", "am3-aml-s19jproplus"),
        ("am3-s19kpro", "am3-aml-s19kpro"),
    ],
)
def test_admit_all_four_7mtd_targets_and_reject_mismatches(target: str, platform: str) -> None:
    spec = m7.admit_7mtd_target(target, platform)
    assert spec["gpio437_on"] == 0
    assert spec["gpio437_off"] == 1
    with pytest.raises(m7.Aml7MtdError):
        m7.admit_7mtd_target(target, "am3-aml-wrong")


def test_reject_non_7mtd_targets() -> None:
    for bad in ("am3-s19k", "am3-s21", "am3-t21", ""):
        with pytest.raises(m7.Aml7MtdError):
            m7.admit_7mtd_target(bad)


def test_16mib_vendor_headroom_boundary_enforcement() -> None:
    block = 4096
    files = [10 * 1024 * 1024, 15 * 1024 * 1024, 32768]
    exact = (
        25 * 1024 * 1024
        + 32768
        + (3 * len(files) + 2 * 2) * block
        + m7.AML_7MTD_VENDOR_RESERVE_BYTES
    )
    assert m7.check_nvdata_headroom(exact, block, files, new_directories=2) == 0
    assert m7.check_nvdata_headroom(exact + 8192, block, files, new_directories=2) == 8192
    with pytest.raises(m7.Aml7MtdError, match="headroom"):
        m7.check_nvdata_headroom(exact - 1, block, files, new_directories=2)
    with pytest.raises(m7.Aml7MtdError, match="exceeds maximum"):
        m7.check_nvdata_headroom(200 * 1024 * 1024, block, [m7.AML_7MTD_MAX_BUNDLE_BYTES + 1])


def test_nand_env_crc32_stage_commit_revert_and_recursion_guard() -> None:
    stock = {"bootdelay": "1", "bootcmd": "run storeboot"}
    blob = m7.encode_nand_env_blob(stock)
    assert len(blob) == 65536
    assert m7.parse_nand_env_blob(blob) == stock

    # Corrupt 1 bit -> CRC32 mismatch refused.
    bad = bytearray(blob)
    bad[50] ^= 0x80
    with pytest.raises(m7.Aml7MtdError, match="CRC32 mismatch"):
        m7.parse_nand_env_blob(bytes(bad))

    # Stage slot-a from stock.
    staged_a = m7.plan_nand_env_stage(stock, "a")
    assert staged_a["dcent_stock_bootcmd"] == "run storeboot"
    assert staged_a["dcent_slot"] == "a"
    assert staged_a["dcent_boot_pending"] == "1"
    assert "dcent_prev_slot" not in staged_a
    assert "run dcent_stock_bootcmd" in staged_a["bootcmd"]

    # Commit slot-a, then upgrade into slot-b -> preserves stock bootcmd & records prev_slot=a.
    committed_a = m7.plan_nand_env_commit(staged_a)
    assert committed_a["dcent_boot_pending"] == "0"
    staged_b = m7.plan_nand_env_stage(committed_a, "b")
    assert staged_b["dcent_stock_bootcmd"] == "run storeboot"
    assert staged_b["dcent_slot"] == "b"
    assert staged_b["dcent_prev_slot"] == "a"
    assert staged_b["dcent_boot_pending"] == "1"

    # Deterministic revert restores stock bootcmd and strips DCENT selector vars.
    reverted = m7.plan_nand_env_revert(staged_b)
    assert reverted["bootcmd"] == "run storeboot"
    for key in (
        "dcent_stock_bootcmd",
        "dcent_slot",
        "dcent_prev_slot",
        "dcent_boot_pending",
        "dcent_boot_slot",
    ):
        assert key not in reverted

    # Recursion guard refuses recording DCENT bootcmd as dcent_stock_bootcmd.
    with pytest.raises(m7.Aml7MtdError, match="DCENT-managed"):
        m7.plan_nand_env_stage({"bootcmd": m7.synthesize_rollback_bootcmd()}, "a")


def test_generated_shell_commands_contain_7mtd_guard_mountinfo_and_zero_python3_or_raw_mtd() -> None:
    expected_digests = {name: (1024, "b" * 64) for name in m7.AML_7MTD_REQUIRED_BUNDLE_FILES}
    stage_cmd = m7.build_7mtd_stage_shell_command(
        remote_stage_dir="/tmp/dcent-7mtd-test",
        target_slot="a",
        board_target="am3-s19jproplus",
        version="0.11.0",
        manifest_sha256="a" * 64,
        expected_digests=expected_digests,
    )
    revert_cmd = m7.build_7mtd_revert_shell_command(clean_slots=True)
    for cmd in (stage_cmd, revert_cmd):
        assert 'mtd5: 00500000 00020000 "config"' in cmd
        assert 'mtd6: 0b900000 00020000 "nvdata"' in cmd
        assert "flash_erase" not in cmd
        assert "nandwrite" not in cmd
        assert "ubiformat" not in cmd
        assert "python3" not in cmd
        assert "mountinfo" in cmd
        assert "nvdada_log" in cmd
    assert "gpio437" in stage_cmd
    assert "fw_setenv dcent_boot_pending 1" in stage_cmd
    assert 'fw_setenv bootcmd "$stock"' in revert_cmd
    assert '$NVDATA_MNT/dcentos/native-boot/slot-a' in revert_cmd


def test_verify_7mtd_signed_bundle_refuses_tampering_missing_files_wrong_key_and_slot_mismatch(
    tmp_path: Path,
) -> None:
    # 1. Valid slot-agnostic bundle passes for both slot-a and slot-b.
    bundle_ab, pub_pem, priv = _make_signed_local_bundle(
        tmp_path / "bundle-ab",
        board_target="am3-s19jproplus",
        copy_directory=m7.AML_7MTD_SLOT_AGNOSTIC_COPY_DIR,
    )
    for slot in ("a", "b"):
        info = m7.verify_7mtd_signed_bundle(
            bundle_ab,
            release_pubkey=pub_pem,
            expected_board_target="am3-s19jproplus",
            target_slot=slot,
            expected_manifest_sha256="a" * 64,
        )
        assert info["copy_directory"] == m7.AML_7MTD_SLOT_AGNOSTIC_COPY_DIR

    # 2. Wrong release public key refused.
    other_pub = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with pytest.raises(m7.Aml7MtdError, match="NATIVE_BOOT.sig verification failed"):
        m7.verify_7mtd_signed_bundle(bundle_ab, release_pubkey=other_pub, expected_board_target="am3-s19jproplus")

    # 3. Tampered boot-ubifs.scr refused.
    b_tamper_scr = tmp_path / "tamper-scr"
    shutil.copytree(bundle_ab, b_tamper_scr)
    (b_tamper_scr / "boot-ubifs.scr").write_bytes(_make_uboot_script_uimage("echo EVIL\n"))
    with pytest.raises(m7.Aml7MtdError, match="digest/size mismatch for boot-ubifs.scr"):
        m7.verify_7mtd_signed_bundle(b_tamper_scr, release_pubkey=pub_pem, expected_board_target="am3-s19jproplus")

    # 4. Tampered boot-guard.bin refused.
    b_tamper_grd = tmp_path / "tamper-guard"
    shutil.copytree(bundle_ab, b_tamper_grd)
    raw_g = bytearray((b_tamper_grd / "boot-guard.bin").read_bytes())
    raw_g[0] ^= 0xFF
    (b_tamper_grd / "boot-guard.bin").write_bytes(bytes(raw_g))
    with pytest.raises(m7.Aml7MtdError, match="digest/size mismatch for boot-guard.bin"):
        m7.verify_7mtd_signed_bundle(b_tamper_grd, release_pubkey=pub_pem, expected_board_target="am3-s19jproplus")

    # 5. Missing boot-ubifs.scr refused.
    b_miss = tmp_path / "miss-scr"
    shutil.copytree(bundle_ab, b_miss)
    (b_miss / "boot-ubifs.scr").unlink()
    with pytest.raises(m7.Aml7MtdError, match="missing required file: boot-ubifs.scr"):
        m7.verify_7mtd_signed_bundle(b_miss, release_pubkey=pub_pem, expected_board_target="am3-s19jproplus")

    # 6. Slot-pinned slot-a bundle succeeds for slot-a, REFUSED for slot-b!
    bundle_a, pub_a, _ = _make_signed_local_bundle(
        tmp_path / "bundle-a",
        board_target="am3-s19jproplus",
        copy_directory="/dcentos/native-boot/slot-a",
        priv_key=priv,
    )
    m7.verify_7mtd_signed_bundle(bundle_a, release_pubkey=pub_a, expected_board_target="am3-s19jproplus", target_slot="a")
    with pytest.raises(m7.Aml7MtdError, match="incompatible with target slot-b"):
        m7.verify_7mtd_signed_bundle(bundle_a, release_pubkey=pub_a, expected_board_target="am3-s19jproplus", target_slot="b")

    # 7. Hash-addressed copy_directory refused for A/B 7-MTD staging!
    bundle_hash, pub_h, _ = _make_signed_local_bundle(
        tmp_path / "bundle-hash",
        board_target="am3-s19jproplus",
        copy_directory="/dcentos/native-boot/" + "b" * 64,
        priv_key=priv,
    )
    with pytest.raises(m7.Aml7MtdError, match="not an admissible A/B slot path"):
        m7.verify_7mtd_signed_bundle(bundle_hash, release_pubkey=pub_h, expected_board_target="am3-s19jproplus")


def test_backup_artifact_inspection_catches_missing_or_tampered_files(tmp_path: Path) -> None:
    art = _make_verified_7mtd_backup_dir(tmp_path / "backup")
    ok, msg = m7.inspect_7mtd_backup_artifact(
        art, expected_mac="02:00:00:00:77:01", expected_board_target="am3-s19jproplus"
    )
    assert ok, msg

    # Wrong MAC refused.
    ok_mac, _ = m7.inspect_7mtd_backup_artifact(art, expected_mac="02:00:00:00:99:99")
    assert not ok_mac

    # Tampered mtd5 config backup refused.
    mtd5_bak = art / "mtd_backup/mtd5_config.padbad.bin"
    with mtd5_bak.open("r+b") as fh:
        fh.seek(0)
        fh.write(b"TAMPERED")
    ok_tamper, msg_tamper = m7.inspect_7mtd_backup_artifact(art)
    assert not ok_tamper
    assert "SHA-256 mismatch" in msg_tamper


def test_stage_7mtd_enforces_backup_first_and_refuses_6mtd_before_upload(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    miner = Miner(ip="192.0.2.77", model="Antminer S19j Pro+", mac="02:00:00:00:77:01")
    bundle, pub_pem, priv = _make_signed_local_bundle(tmp_path / "bundle", board_target="am3-s19jproplus")

    # 1. Missing backup -> refused before any SSH call!
    called_ssh: list[str] = []

    async def fail_if_ssh(*args, **kwargs):
        called_ssh.append(str(args))
        return ""

    monkeypatch.setattr(m7, "ssh_command", fail_if_ssh)
    monkeypatch.setattr(m7, "ssh_upload", fail_if_ssh)
    with pytest.raises(m7.Aml7MtdError, match="backup-first"):
        asyncio.run(
            m7.stage_7mtd_nvdata_bundle(
                miner,
                bundle,
                tmp_path / "empty-art",
                release_pubkey=pub_pem,
                board_target="am3-s19jproplus",
                version="0.11.0",
                manifest_sha256="a" * 64,
                user="root",
                password="pw",
            )
        )
    assert called_ssh == []

    # 2. Valid backup, but live target reports 6-MTD -> refused BEFORE any upload!
    art = _make_verified_7mtd_backup_dir(tmp_path / "good-backup")
    uploads: list[str] = []

    async def ssh_6mtd(ip, user, pwd, cmd, **kwargs):
        return PROC_MTD_6MTD + "---DCENT_SLOT---\n"

    async def track_upload(ip, user, pwd, src, dst, **kwargs):
        uploads.append(dst)
        return True

    monkeypatch.setattr(m7, "ssh_command", ssh_6mtd)
    monkeypatch.setattr(m7, "ssh_upload", track_upload)
    with pytest.raises(m7.Aml7MtdError, match="6-MTD"):
        asyncio.run(
            m7.stage_7mtd_nvdata_bundle(
                miner,
                bundle,
                art,
                release_pubkey=pub_pem,
                board_target="am3-s19jproplus",
                version="0.11.0",
                manifest_sha256="a" * 64,
                user="root",
                password="pw",
            )
        )
    assert uploads == []

    # 2b. Slot-a-pinned bundle refused BEFORE upload when live active slot is 'a' (inactive target='b')!
    bundle_a_only, pub_a, _ = _make_signed_local_bundle(
        tmp_path / "bundle-a-only",
        board_target="am3-s19jproplus",
        copy_directory="/dcentos/native-boot/slot-a",
        priv_key=priv,
    )

    async def ssh_7mtd_slot_a(ip, user, pwd, cmd, **kwargs):
        return PROC_MTD_7MTD + "---DCENT_SLOT---\na\n"

    monkeypatch.setattr(m7, "ssh_command", ssh_7mtd_slot_a)
    with pytest.raises(m7.Aml7MtdError, match="incompatible with target slot-b"):
        asyncio.run(
            m7.stage_7mtd_nvdata_bundle(
                miner,
                bundle_a_only,
                art,
                release_pubkey=pub_a,
                board_target="am3-s19jproplus",
                version="0.11.0",
                manifest_sha256="a" * 64,
                user="root",
                password="pw",
            )
        )
    assert uploads == []

    # 3. Valid backup + live 7-MTD (active slot 'a') -> stages into inactive slot 'b', 0 raw mtd writes, 0 python3!
    commands_seen: list[str] = []

    async def ssh_7mtd(ip, user, pwd, cmd, **kwargs):
        commands_seen.append(cmd)
        if "---DCENT_SLOT---" in cmd:
            return PROC_MTD_7MTD + "---DCENT_SLOT---\na\n"
        if "echo MKOK" in cmd:
            return "MKOK\n"
        if m7.AML_7MTD_STAGE_OK_SENTINEL in cmd:
            assert "flash_erase" not in cmd
            assert "nandwrite" not in cmd
            assert "python3" not in cmd
            assert "fw_setenv dcent_slot b " in cmd
            assert '[ "$rb_slot" = b ]' in cmd
            return m7.AML_7MTD_STAGE_OK_SENTINEL + "\n"
        return ""

    monkeypatch.setattr(m7, "ssh_command", ssh_7mtd)
    receipt = asyncio.run(
        m7.stage_7mtd_nvdata_bundle(
            miner,
            bundle,
            art,
            release_pubkey=pub_pem,
            board_target="am3-s19jproplus",
            version="0.11.0",
            manifest_sha256="a" * 64,
            user="root",
            password="pw",
        )
    )
    assert receipt["target_slot"] == "slot-b"
    assert receipt["raw_mtd0_to_mtd5_writes"] == 0
    assert (art / "amlogic_7mtd_stage_receipt.json").is_file()
    assert len(uploads) == len(m7.AML_7MTD_REQUIRED_BUNDLE_FILES)


def test_firmware_backup_7mtd_capture_inspect_and_revert(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    miner = Miner(ip="192.0.2.78", model="Antminer S19j Pro+", mac="02:00:00:00:77:02")
    miner.platform.board_target = "am3-s19jproplus"
    env_blob = m7.encode_nand_env_blob({"bootdelay": "1", "bootcmd": "run storeboot"})

    async def fake_auth(*args, **kwargs):
        return "root", "pw"

    async def fake_ssh_cmd(ip, user, pwd, cmd, **kwargs):
        # Prove NO remote SSH command assumes python3 on stock/VNish BusyBox Linux!
        assert "python3" not in cmd, f"unexpected remote python3 in SSH cmd: {cmd}"
        if "DCENT_7MTD_GUARD_OK" in cmd:
            return PROC_MTD_7MTD + "DCENT_7MTD_GUARD_OK\n"
        if "nanddump" in cmd or "dd if=/dev/nand_env" in cmd:
            return fb._AMLOGIC_DUMP_OK_SENTINEL + "\n"
        if cmd.startswith("fw_printenv"):
            return "bootdelay=1\nbootcmd=run storeboot\n"
        if "/sys/class/ubi/ubi0/mtd_num" in cmd:
            return (
                "mtd_num=6\n"
                "volumes_count=1\n"
                "ro_mode=0\n"
                "min_io_size=2048\n"
                "leb_size=126976\n"
                "volume_name=nvdada_log\n"
                "volume_type=dynamic\n"
                "corrupted=0\n"
                "reserved_ebs=1400\n"
            )
        if m7.AML_7MTD_REVERT_OK_SENTINEL in cmd:
            return m7.AML_7MTD_REVERT_OK_SENTINEL + "\n"
        return ""

    async def fake_download(ip, user, pwd, remote, local_dst, **kwargs):
        dst = Path(local_dst)
        if "nand_env" in dst.name or "env" in remote:
            dst.write_bytes(env_blob)
            return True
        for idx, (name, sz) in enumerate(SEVEN_MTD_ROWS[:6]):
            if f"mtd{idx}_" in dst.name:
                with dst.open("wb") as fh:
                    fh.write(f"sim-mtd{idx}-{name}".encode())
                    fh.seek(sz - 1)
                    fh.write(b"\xff")
                return True
        return False

    monkeypatch.setattr(fb, "_resolve_ssh_auth", fake_auth)
    monkeypatch.setattr(fb, "ssh_command", fake_ssh_cmd)
    monkeypatch.setattr(fb, "ssh_download", fake_download)
    monkeypatch.setattr(m7, "ssh_command", fake_ssh_cmd)

    out_dir = tmp_path / "captured-7mtd"
    res = asyncio.run(fb.backup_amlogic_7mtd_pre_install(miner, out_dir))
    assert res is not None
    assert res["layout"] == "7mtd"
    assert res["readback_verified"] is True
    assert res["partitions_backed_up"] == [f"/dev/mtd{i}" for i in range(6)]

    state, msg = fb.inspect_amlogic_7mtd_backup_state(miner, out_dir)
    assert state == "backup_verified", msg

    # Deterministic stock revert succeeds and emits receipt.
    rev = asyncio.run(fb.revert_amlogic_7mtd_to_stock(miner, out_dir))
    assert rev is not None
    assert rev["reverted_to_stock"] is True
    assert rev["raw_mtd0_to_mtd5_writes"] == 0
    assert (out_dir / "amlogic_7mtd_revert_receipt.json").is_file()

    # 6-MTD target fails seven_mtd_write_guard -> backup_amlogic_7mtd_pre_install returns None!
    async def fail_6mtd_guard(ip, user, pwd, cmd, **kwargs):
        return ""

    monkeypatch.setattr(fb, "ssh_command", fail_6mtd_guard)
    assert asyncio.run(fb.backup_amlogic_7mtd_pre_install(miner, tmp_path / "fail-6mtd")) is None


def test_install_amlogic_7mtd_nvdata_sh_syntax_and_zero_raw_mtd_writers() -> None:
    assert INSTALL_7MTD_SH.is_file()
    bash = shutil.which("bash")
    assert bash is not None
    check = subprocess.run([bash, "-n", str(INSTALL_7MTD_SH)], capture_output=True, text=True)
    assert check.returncode == 0, check.stderr

    src = INSTALL_7MTD_SH.read_text(encoding="utf-8")
    exec_lines = "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("#"))
    assert "flash_erase" not in exec_lines
    assert "nandwrite" not in exec_lines
    assert "ubiformat" not in exec_lines
    assert "StrictHostKeyChecking=yes" in src
    assert "install_amlogic_persistent.sh" in src
    assert "dcent_stock_bootcmd" in src
    assert "--pubkey" in src
    assert "mountinfo" in src
    assert "16384" in src
    assert "--revert" in src
    assert "--backup-only" in src
    # Verify NO run_ssh invocation sends python3 to the remote stock/VNish BusyBox miner!
    for match in re.finditer(r'run_ssh\s+(".*?"|\'.*?\')', src, flags=re.DOTALL):
        assert "python3" not in match.group(1), f"remote python3 found in run_ssh: {match.group(1)[:120]}"


def test_real_posix_sh_nvdata_mount_resolver_stock_unmounted_and_shadowing(tmp_path: Path) -> None:
    """Execute the pure POSIX sh mount resolver with ZERO python3 in PATH across:
    stock /nvdata mount, unmounted -> mount -> readback, readback failure, ro, overmount, shadowing submount.
    """
    # Build a restricted bin directory containing ONLY BusyBox-equivalent POSIX utilities (NO python3!).
    posix_bin = tmp_path / "posix_bin"
    posix_bin.mkdir()
    for tool in ("sh", "awk", "cat", "mkdir", "rm", "mv", "cp", "wc", "tr", "sed", "sha256sum", "sync", "df"):
        real = shutil.which(tool)
        assert real is not None, f"missing host {tool}"
        (posix_bin / tool).symlink_to(real)
    assert not (posix_bin / "python3").exists()

    sys_ubi = tmp_path / "sys_ubi"
    (sys_ubi / "ubi0").mkdir(parents=True)
    (sys_ubi / "ubi0_0").mkdir(parents=True)
    (sys_ubi / "ubi0/mtd_num").write_text("6\n")
    (sys_ubi / "ubi0/ro_mode").write_text("0\n")
    (sys_ubi / "ubi0_0/name").write_text("nvdada_log\n")
    (sys_ubi / "ubi0_0/corrupted").write_text("0\n")

    stock_nvdata = tmp_path / "nvdata"
    stock_nvdata.mkdir()
    default_mnt = tmp_path / "mnt/dcentos-nvdata"
    mi = tmp_path / "mountinfo"
    resolver = m7.build_7mtd_nvdata_mount_resolver_sh()
    run_snippet = resolver + 'dcent_resolve_7mtd_nvdata_mount && printf "%s:%s\\n" "$NVDATA_MNT" "$DCENT_WE_MOUNTED_NVDATA"'

    def run_sh(extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": str(posix_bin),
            "DCENT_SYS_CLASS_UBI": str(sys_ubi),
            "DCENT_MOUNTINFO": str(mi),
            "DCENT_NVDATA_DEFAULT_MOUNT": str(default_mnt),
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(["/bin/sh", "-eu", "-c", run_snippet], env=env, capture_output=True, text=True)

    # 1. Stock/VNish live rw ubifs mount at /nvdata -> resolves /nvdata with WE_MOUNTED=0.
    mi.write_text(
        f"21 1 0:18 / / rw,relatime - rootfs rootfs rw\n"
        f"35 21 0:25 / {stock_nvdata} rw,relatime - ubifs ubi0:nvdada_log rw,sync\n"
    )
    r = run_sh()
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == f"{stock_nvdata}:0"

    # 2. Unmounted ubi0:nvdada_log -> runs `mount -t ubifs ubi0:nvdada_log <default_mnt>` and verifies readback!
    mount_log = tmp_path / "mount.log"
    mount_stub = posix_bin / "mount"
    mount_stub.write_text(
        "#!/bin/sh\nset -eu\n"
        f'printf "%s\\n" "$*" >> "{mount_log}"\n'
        'if [ "${FAKE_MOUNT_UPDATE:-1}" = "1" ]; then\n'
        f'  printf "40 21 0:25 / %s rw,relatime - ubifs ubi0:nvdada_log rw,sync\\n" "$4" >> "{mi}"\n'
        'fi\n'
    )
    mount_stub.chmod(0o755)
    mi.write_text("21 1 0:18 / / rw,relatime - rootfs rootfs rw\n")
    r_mnt = run_sh()
    assert r_mnt.returncode == 0, r_mnt.stderr
    assert r_mnt.stdout.strip() == f"{default_mnt}:1"
    assert f"-t ubifs ubi0:nvdada_log {default_mnt}" in mount_log.read_text()

    # 3. Unmounted ubi0:nvdada_log where mount returns 0 but mountinfo readback disagrees -> FAIL CLOSED!
    mi.write_text("21 1 0:18 / / rw,relatime - rootfs rootfs rw\n")
    r_bad_rb = run_sh({"FAKE_MOUNT_UPDATE": "0"})
    assert r_bad_rb.returncode != 0
    assert "readback mismatch" in r_bad_rb.stderr

    # 4. Read-only ubifs mount -> FAIL CLOSED!
    mi.write_text(f"35 21 0:25 / {stock_nvdata} ro,relatime - ubifs ubi0:nvdada_log ro\n")
    assert run_sh().returncode != 0

    # 5. Overmounted tmpfs on top of /nvdata -> FAIL CLOSED (never tries to remount)!
    mi.write_text(
        f"35 21 0:25 / {stock_nvdata} rw,relatime - ubifs ubi0:nvdada_log rw,sync\n"
        f"36 35 0:30 / {stock_nvdata} rw,relatime - tmpfs tmpfs rw\n"
    )
    assert run_sh().returncode != 0

    # 6. Shadowing submount inside /nvdata/dcentos/native-boot -> FAIL CLOSED!
    mi.write_text(
        f"35 21 0:25 / {stock_nvdata} rw,relatime - ubifs ubi0:nvdada_log rw,sync\n"
        f"39 35 0:31 / {stock_nvdata}/dcentos/native-boot rw,relatime - tmpfs tmpfs rw\n"
    )
    assert run_sh().returncode != 0


def test_real_posix_sh_stage_and_revert_execution_without_python3_on_stock_nvdata(tmp_path: Path) -> None:
    """Execute the pure POSIX sh stage + revert commands with ZERO python3 on PATH against
    a stock `/nvdata` mountpoint and prove slot-a lands, env flips, and revert cleans `/nvdata`."""
    posix_bin = tmp_path / "posix_bin"
    posix_bin.mkdir()
    for tool in ("sh", "awk", "cat", "mkdir", "rm", "mv", "cp", "wc", "tr", "sed", "sha256sum", "sync", "df", "grep"):
        real = shutil.which(tool)
        assert real is not None
        (posix_bin / tool).symlink_to(real)
    assert not (posix_bin / "python3").exists()

    # Pure POSIX sh fw_printenv / fw_setenv backed by a flat key=value file (ZERO python3!).
    env_file = tmp_path / "nand_env.kv"
    env_file.write_text("bootcmd=run storeboot\n")
    (posix_bin / "fw_printenv").write_text(
        "#!/bin/sh\nset -eu\n"
        'no_key=0; if [ "${1:-}" = "-n" ]; then no_key=1; shift; fi\n'
        'key="$1"\n'
        f'line=$(awk -v k="$key" \'BEGIN {{ p = k "=" }} index($0, p) == 1 {{ print; found = 1; exit }} END {{ if (!found) exit 1 }}\' "{env_file}") || exit 1\n'
        'if [ "$no_key" = "1" ]; then printf "%s\\n" "${line#*=}"; else printf "%s\\n" "$line"; fi\n'
    )
    (posix_bin / "fw_printenv").chmod(0o755)
    (posix_bin / "fw_setenv").write_text(
        "#!/bin/sh\nset -eu\n"
        'key="$1"; shift\n'
        f'awk -v k="$key" \'BEGIN {{ p = k "=" }} index($0, p) != 1 {{ print }}\' "{env_file}" > "{env_file}.tmp"\n'
        'if [ "$#" -gt 0 ]; then printf "%s=%s\\n" "$key" "$*" >> '
        f'"{env_file}.tmp"; fi\n'
        f'mv "{env_file}.tmp" "{env_file}"\n'
    )
    (posix_bin / "fw_setenv").chmod(0o755)

    # Stock/VNish mountpoint at /nvdata + UBI0 sysfs + GPIO437 sysfs + /data.
    stock_nvdata = tmp_path / "nvdata"
    stock_nvdata.mkdir()
    sys_ubi = tmp_path / "sys_ubi"
    (sys_ubi / "ubi0").mkdir(parents=True)
    (sys_ubi / "ubi0_0").mkdir(parents=True)
    (sys_ubi / "ubi0/mtd_num").write_text("6\n")
    (sys_ubi / "ubi0/ro_mode").write_text("0\n")
    (sys_ubi / "ubi0_0/name").write_text("nvdada_log\n")
    (sys_ubi / "ubi0_0/corrupted").write_text("0\n")
    mi = tmp_path / "mountinfo"
    mi.write_text(f"35 21 0:25 / {stock_nvdata} rw,relatime - ubifs ubi0:nvdada_log rw,sync\n")

    gpio_root = tmp_path / "gpio"
    (gpio_root / "gpio437").mkdir(parents=True)
    (gpio_root / "gpio437/active_low").write_text("0\n")
    (gpio_root / "gpio437/direction").write_text("out\n")
    (gpio_root / "gpio437/value").write_text("1\n")

    # Build a signed bundle and stage it in remote_tmp.
    bundle_dir, pub_pem, _ = _make_signed_local_bundle(tmp_path / "bundle", board_target="am3-s19jproplus")
    verified = m7.verify_7mtd_signed_bundle(
        bundle_dir, release_pubkey=pub_pem, expected_board_target="am3-s19jproplus", target_slot="a"
    )
    remote_tmp = tmp_path / "remote_upload"
    shutil.copytree(bundle_dir, remote_tmp)

    stage_cmd = m7.build_7mtd_stage_shell_command(
        remote_stage_dir=str(remote_tmp),
        target_slot="a",
        board_target="am3-s19jproplus",
        version="0.11.0",
        manifest_sha256="a" * 64,
        expected_digests=verified["digests"],  # type: ignore[arg-type]
    )
    revert_cmd = m7.build_7mtd_revert_shell_command(clean_slots=True)
    # Substitute only the host-unreadable /proc/mtd & /sys/class/mtd subshell guard with `true`,
    # and adapt regular-file gpio direction='high' -> 'out' (Linux sysfs translates high->out on write).
    guard = m7.seven_mtd_write_guard()
    stage_exec = stage_cmd.replace(guard, "true").replace("printf high >", "printf out >")
    revert_exec = revert_cmd.replace(guard, "true")

    data_dir = tmp_path / "data"
    env = {
        "PATH": str(posix_bin),
        "DCENT_SYS_CLASS_UBI": str(sys_ubi),
        "DCENT_MOUNTINFO": str(mi),
        "DCENT_GPIO_ROOT": str(gpio_root),
        "DCENT_DATA_DIR": str(data_dir),
    }

    r_stage = subprocess.run(["/bin/sh", "-c", stage_exec], env=env, capture_output=True, text=True)
    assert r_stage.returncode == 0, r_stage.stdout + r_stage.stderr
    assert r_stage.stdout.strip().splitlines()[-1] == m7.AML_7MTD_STAGE_OK_SENTINEL

    # Verify files landed on the REAL stock `/nvdata` mountpoint (NOT `/mnt/dcentos-nvdata`!).
    slot_a = stock_nvdata / "dcentos/native-boot/slot-a"
    for req in (*m7.AML_7MTD_REQUIRED_BUNDLE_FILES, "SLOT_MANIFEST.json"):
        assert (slot_a / req).is_file(), f"missing {req} in {slot_a}"
    assert (data_dir / ".firstboot-pending").is_file()
    env_text = env_file.read_text()
    assert "dcent_slot=a\n" in env_text
    assert "dcent_boot_pending=1\n" in env_text
    assert "dcent_stock_bootcmd=run storeboot\n" in env_text

    # Now execute pure POSIX sh revert -> restores stock bootcmd AND removes /nvdata/.../slot-a!
    r_rev = subprocess.run(["/bin/sh", "-c", revert_exec], env=env, capture_output=True, text=True)
    assert r_rev.returncode == 0, r_rev.stdout + r_rev.stderr
    assert r_rev.stdout.strip().splitlines()[-1] == m7.AML_7MTD_REVERT_OK_SENTINEL
    assert not slot_a.exists()
    assert not (data_dir / ".firstboot-pending").exists()
    rev_env = env_file.read_text()
    assert "bootcmd=run storeboot\n" in rev_env
    assert "dcent_slot=" not in rev_env
    assert "dcent_stock_bootcmd=" not in rev_env


def test_install_amlogic_7mtd_nvdata_sh_host_verification_positive_and_negative(tmp_path: Path) -> None:
    """Execute install_amlogic_7mtd_nvdata.sh --dry-run with a stubbed ssh binary (no network)
    proving host-side UBI metadata formatting + Ed25519 NATIVE_BOOT.sig verification + slot enforcement."""
    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir()
    env_blob = m7.encode_nand_env_blob({"bootdelay": "1", "bootcmd": "run storeboot", "dcent_slot": "a"})
    env_blob_file = tmp_path / "sim_nand_env.bin"
    env_blob_file.write_bytes(env_blob)
    # Create tiny sparse mtd0..mtd5 blobs for nanddump stdout responses.
    mtd_dir = tmp_path / "sim_mtds"
    mtd_dir.mkdir()
    for idx, (_name, sz) in enumerate(SEVEN_MTD_ROWS[:6]):
        p = mtd_dir / f"mtd{idx}.bin"
        with p.open("wb") as fh:
            fh.seek(sz - 1)
            fh.write(b"\xff")

    ssh_stub = stub_bin / "ssh"
    ssh_stub.write_text(
        "#!/bin/sh\nset -eu\n"
        'cmd=""\n'
        'for arg in "$@"; do cmd="$arg"; done\n'
        'case "$cmd" in\n'
        '  *python3*) echo "ERROR: remote python3 forbidden" >&2; exit 88 ;;\n'
        '  *PREFLIGHT_7MTD_OK*) echo PREFLIGHT_7MTD_OK ;;\n'
        f'  *"nanddump --bb=padbad --omitoob -q /dev/mtd0"*) cat "{mtd_dir}/mtd0.bin" ;;\n'
        f'  *"nanddump --bb=padbad --omitoob -q /dev/mtd1"*) cat "{mtd_dir}/mtd1.bin" ;;\n'
        f'  *"nanddump --bb=padbad --omitoob -q /dev/mtd2"*) cat "{mtd_dir}/mtd2.bin" ;;\n'
        f'  *"nanddump --bb=padbad --omitoob -q /dev/mtd3"*) cat "{mtd_dir}/mtd3.bin" ;;\n'
        f'  *"nanddump --bb=padbad --omitoob -q /dev/mtd4"*) cat "{mtd_dir}/mtd4.bin" ;;\n'
        f'  *"nanddump --bb=padbad --omitoob -q /dev/mtd5"*) cat "{mtd_dir}/mtd5.bin" ;;\n'
        f'  *"dd if=/dev/nand_env"*) cat "{env_blob_file}" ;;\n'
        '  "fw_printenv") printf "bootdelay=1\\nbootcmd=run storeboot\\ndcent_slot=a\\n" ;;\n'
        f'  "cat /proc/mtd") printf %s "{PROC_MTD_7MTD}" ;;\n'
        '  *"/sys/class/ubi/ubi0/mtd_num"*) printf "mtd_num=6\\nvolumes_count=1\\nro_mode=0\\nmin_io_size=2048\\nleb_size=126976\\nvolume_name=nvdada_log\\nvolume_type=dynamic\\ncorrupted=0\\nreserved_ebs=1400\\n" ;;\n'
        '  *"dcent_slot"*) printf "a\\n" ;;\n'
        '  *) echo "unexpected ssh cmd: $cmd" >&2; exit 99 ;;\n'
        'esac\n'
    )
    ssh_stub.chmod(0o755)

    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("192.0.2.77 ssh-ed25519 AAAA\n")

    bundle_ab, pub_pem, priv = _make_signed_local_bundle(
        tmp_path / "bundle-ab",
        board_target="am3-s19jproplus",
        copy_directory=m7.AML_7MTD_SLOT_AGNOSTIC_COPY_DIR,
    )
    pub_file = tmp_path / "release_ed25519.pub"
    pub_file.write_bytes(pub_pem)

    env = dict(os.environ, PATH=f"{stub_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}")

    def run_inst(bundle: Path, pub: Path, art: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                str(INSTALL_7MTD_SH),
                "192.0.2.77",
                "--artifact-dir",
                str(art),
                "--known-hosts",
                str(known_hosts),
                "--variant",
                "am3-s19jproplus",
                "--bundle",
                str(bundle),
                "--pubkey",
                str(pub),
                "--dry-run",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    # 1. Valid slot-agnostic bundle -> PASSES dry-run for inactive slot-b!
    r_ok = run_inst(bundle_ab, pub_file, tmp_path / "art-ok")
    assert r_ok.returncode == 0, r_ok.stdout + r_ok.stderr
    assert "DRY_RUN_7MTD_OK" in r_ok.stdout
    assert "slot-b" in r_ok.stdout
    ubifs_json = json.loads((tmp_path / "art-ok/ubifs_metadata.json").read_text())
    assert ubifs_json["volume_name"] == "nvdada_log"
    assert ubifs_json["leb_size"] == 126976

    # 2. Tampered boot-ubifs.scr -> HARD REFUSED!
    b_bad_scr = tmp_path / "bundle-bad-scr"
    shutil.copytree(bundle_ab, b_bad_scr)
    (b_bad_scr / "boot-ubifs.scr").write_bytes(_make_uboot_script_uimage("echo EVIL\n"))
    r_scr = run_inst(b_bad_scr, pub_file, tmp_path / "art-scr")
    assert r_scr.returncode != 0
    assert "digest/size mismatch for boot-ubifs.scr" in r_scr.stderr

    # 3. Wrong pinned --pubkey -> HARD REFUSED!
    wrong_pub = tmp_path / "wrong.pub"
    wrong_pub.write_bytes(
        Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    r_key = run_inst(bundle_ab, wrong_pub, tmp_path / "art-key")
    assert r_key.returncode != 0
    assert "NATIVE_BOOT.sig verification failed" in r_key.stderr

    # 4. Slot-a-pinned bundle when active slot is 'a' (inactive target is slot-b) -> HARD REFUSED!
    bundle_a, _, _ = _make_signed_local_bundle(
        tmp_path / "bundle-slot-a",
        board_target="am3-s19jproplus",
        copy_directory="/dcentos/native-boot/slot-a",
        priv_key=priv,
    )
    r_slot = run_inst(bundle_a, pub_file, tmp_path / "art-slot")
    assert r_slot.returncode != 0
    assert "incompatible with target slot-b" in r_slot.stderr
