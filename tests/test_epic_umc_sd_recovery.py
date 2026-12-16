# SPDX-License-Identifier: GPL-3.0-only
"""Defensive GPT and interrupted recovery-copy checks."""

from dataclasses import replace
from csv import DictReader
from hashlib import sha256
from io import StringIO
import json
import struct
from zipfile import ZipFile, ZipInfo
from zlib import crc32

import pytest

from dcent_toolbox.cli.app import main
from dcent_toolbox.core import epic_umc_sd_recovery as recovery
from dcent_toolbox.core import current_sd_copy


@pytest.mark.parametrize("output_format", ["table", "json", "csv"])
def test_variants_cli_lists_exact_publisher_assets_without_media_backend(output_format, capsys, monkeypatch):
    def unexpected_backend():
        pytest.fail("variant metadata must be available without the ordinary-file copy backend")

    monkeypatch.setattr(current_sd_copy, "_require_backend", unexpected_backend)
    options = [] if output_format == "table" else [f"--{output_format}"]
    main([*options, "sdcard", "epic-umc-recovery", "variants"])
    captured = capsys.readouterr()
    assert not captured.err
    published = {
        "antminer": ("Standard Antminer", "powerplay-antminer-sdrecovery-v1.28.4-68fe0042.zip",
                     "7736a99f14398cf8a6b07d0867fd363667b2407419b0d1b95f0e9281e7839c62"),
        "legacy-s19": ("Legacy S19", "powerplay-antminer-legacy-s19-sdrecovery-v1.28.4-f3666758.zip",
                       "61bc2050d2553761a57478eeee54aef35b6ac1fffe7b34b3cb04de72834bca02"),
        "dual-antminer": ("Dual Antminer", "powerplay-dual-antminer-sdrecovery-v1.28.4-68fe0042.zip",
                          "006852ea484ab8505a985dd6978dfc70e07c49ce7f943bb03336b73d4210eaa6"),
    }
    if output_format == "table":
        for rail, (label, archive_name, digest) in published.items():
            assert f"{label}  --rail {rail}" in captured.out
            assert archive_name in captured.out and digest in captured.out
        assert "ordinary-file inspect, prepare, resume or verify" in captured.out
        assert "epic-umc-signed-sd-model.md" in captured.out
        assert "epic-umc-source-boot-chain.md" in captured.out
        assert "epic-umc-source-management-sd.md" in captured.out
        assert "build_epic_umc_source_sd.py --rail legacy-s19" in captured.out
        return
    if output_format == "json":
        report = json.loads(captured.out)
        assert report["state"] == "epic_umc_recovery_variants_listed"
        assert report["rail_selection"] == "explicit"
        assert report["ordinary_file_commands"] == ["inspect", "prepare", "resume", "verify"]
        assert report["qemu_model_documentation"].endswith("epic-umc-signed-sd-model.md")
        assert report["source_early_boot_documentation"].endswith("epic-umc-source-boot-chain.md")
        assert report["source_management_documentation"].endswith("epic-umc-source-management-sd.md")
        rows = report["variants"]
        assert all(f"--rail {row['rail']} " in row["source_management_model_command"] for row in rows)
        assert all(row["dcentos_install_authorized"] is False
                   and row["block_device_write_authorized"] is False
                   and row["physical_boot_verified"] is False for row in rows)
    else:
        rows = list(DictReader(StringIO(captured.out)))
    assert len(rows) == len(published)
    assert {row["rail"]: (row["label"], row["archive_name"], row["archive_sha256"]) for row in rows} == published


def test_inspect_can_request_the_early_boot_contract(capsys, monkeypatch):
    def inspect_archive(path, rail, *, boot_contract):
        assert path.name == "recovery.zip" and rail == "legacy-s19" and boot_contract
        return {"state": "epic_umc_recovery_archive_verified",
                "early_boot": {"compatible": ["st,stm32mp153"], "memory_bytes": 256 << 20,
                               "ddr_frequency_khz": 533000, "resident_boot_trust_verified": False}}

    monkeypatch.setattr(recovery, "inspect_archive", inspect_archive)
    main(["--json", "sdcard", "epic-umc-recovery", "inspect",
          "--rail", "legacy-s19", "--archive", "recovery.zip", "--boot-contract"])
    report = json.loads(capsys.readouterr().out)
    assert report["early_boot"]["memory_bytes"] == 256 << 20
    assert not report["early_boot"]["resident_boot_trust_verified"]


def test_early_boot_contract_requires_two_matching_first_stage_copies():
    first_stage = b"STM2" + bytes(68) + b"\0\0\1\0" + bytes(180)
    with pytest.raises(ValueError, match="matching STM32 v1"):
        recovery.describe_early_boot(first_stage, first_stage[:-1] + b"\x01", b"")


def _header(current, other, entries_lba, last_usable, entries):
    header = bytearray(512)
    layout = struct.Struct("<8sIIIIQQQQ16sQIII")
    layout.pack_into(header, 0, b"EFI PART", 0x10000, layout.size, 0, 0, current, other,
                     34, last_usable, b"\x11" * 16, entries_lba, 128, 128, crc32(entries))
    struct.pack_into("<I", header, 16, crc32(header[:layout.size]))
    return header


def test_both_gpt_copies_must_match_even_with_valid_headers(tmp_path):
    profile = recovery.PROFILES["antminer"]
    last_lba = profile.member_size_bytes // 512 - 1
    last_usable = last_lba - 33
    entries = bytearray(128 * 128)
    first = 34
    lbas = {}
    for number, (name, size) in enumerate((
        ("fsbl1", 1024), ("fsbl2", 1024), ("fip", 4096), ("rootfs", 524288), ("rootfs2", 524288),
    ), 1):
        index = (number - 1) * 128
        struct.pack_into("<16s16sQQQ", entries, index, b"\x22" * 16, bytes([number]) * 16,
                         first, first + size - 1, 4 if name == "rootfs" else 0)
        contents = name.encode("utf-16-le")
        entries[index + 56:index + 56 + len(contents)] = contents
        lbas[name] = first
        first += size
    protective = bytearray(512)
    protective[510:512] = b"\x55\xaa"
    protective[450] = 0xEE
    struct.pack_into("<II", protective, 454, 1, last_lba)
    with (tmp_path / "fixture.img").open("w+b") as image:
        image.truncate(profile.member_size_bytes)
        image.write(protective + _header(1, last_lba, 2, last_usable, entries) + entries)
        for name, offset, body in (
            ("fsbl1", 0, b"STM2"), ("fsbl2", 0, b"STM2"), ("fip", 0, b"\x01\x00d\xaa"),
            ("rootfs", 1080, b"\x53\xef"),
        ):
            image.seek(lbas[name] * 512 + offset)
            image.write(body)
        image.seek((last_lba - 32) * 512)
        image.write(entries + _header(last_lba, 1, last_lba - 32, last_usable, entries))
        assert recovery._inspect_image(image, profile)["gpt_crc_and_backup_verified"]
        entries[17] ^= 1
        image.seek((last_lba - 32) * 512)
        image.write(entries + _header(last_lba, 1, last_lba - 32, last_usable, entries))
        with pytest.raises(ValueError, match="Primary and backup recovery GPT entries differ"):
            recovery._inspect_image(image, profile)


@pytest.mark.skipif(not current_sd_copy._backend_available(), reason="requires the Linux anchored-copy backend")
def test_authenticated_interrupted_copy_retains_inode_and_rejects_other_prefix(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    raw = b"ordinary fixture data\x00" * 1024 + bytes(8192)
    profile = recovery.PROFILES["antminer"]
    archived = tmp_path / "held-recovery.zip"
    info = ZipInfo(profile.member_name)
    info.create_system, info.create_version, info.extract_version = 3, 30, 10
    info.external_attr = 0x81A40000
    with ZipFile(archived, "w") as container:
        container.writestr(info, raw)
    monkeypatch.setitem(recovery.PROFILES, "antminer", replace(
        profile,
        zip_size_bytes=archived.stat().st_size,
        zip_sha256=sha256(archived.read_bytes()).hexdigest(),
        member_size_bytes=len(raw),
        member_crc32=crc32(raw),
        member_sha256=sha256(raw).hexdigest(),
    ))
    monkeypatch.setattr(recovery, "_inspect_image", lambda stream, profile: {})
    output = tmp_path / "owned"
    output.mkdir(mode=0o700)
    incomplete = output / profile.member_name
    incomplete.write_bytes(b"alien\n")
    incomplete.chmod(0o600)
    inode = incomplete.stat().st_ino
    with pytest.raises(current_sd_copy.CopyError, match="differs from the authenticated prefix"):
        recovery.prepare_image(archived, "antminer", output, resume=True)
    assert incomplete.read_bytes() == b"alien\n"
    incomplete.write_bytes(raw[:41])
    restored = recovery.prepare_image(archived, "antminer", output, resume=True)
    assert restored["retained_prefix_bytes"] == 41 and restored["full_output_readback"]
    assert incomplete.stat().st_ino == inode and incomplete.read_bytes() == raw
    assert recovery.verify_image(incomplete, "antminer")["full_output_readback"]
