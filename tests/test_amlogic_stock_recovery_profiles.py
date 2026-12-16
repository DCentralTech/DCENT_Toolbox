# SPDX-License-Identifier: GPL-3.0-only
"""Exact original S21/T21/S21Pro recovery-kit host composition controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import zipfile
import zlib

import pytest

from tests.amlogic_kit_inspection import inspect_stock_kits

from dcent_toolbox.core import amlogic_sd_burn_card as card
from dcent_toolbox.core import amlogic_stock_sd as stock
from dcent_toolbox.core.amlogic_stock_recovery_profiles import PROFILES, T21_OEM_PROFILE, admit_stock_recovery, profile_for_target


@pytest.mark.parametrize("alignment", [4, 8])
def test_image_pack_alignment_requires_exact_profile_value(alignment):
    image = bytearray(64 + 19 * 576 + 19 * 8)
    for index, names in enumerate(stock._KINDS):
        offset, record = 64 + 19 * 576 + index * 8, 64 + index * 576
        struct.pack_into("<IIQQQ", image, record, index, 0, 0, offset, 8)
        for start, name in zip((32, 288), names):
            image[record + start:record + start + len(name)] = name.encode()
        image[offset:offset + 8] = bytes([index]) * 8
    struct.pack_into("<IIIQII", image, 0, 0, 2, 0x27B51956, len(image), alignment, 19)
    struct.pack_into("<I", image, 0, zlib.crc32(image[4:]) ^ 0xFFFFFFFF)
    assert len(stock.inspect_image_pack(bytes(image), expected_alignment=alignment)["items"]) == 19
    with pytest.raises(stock.AmlogicStockSdError):
        stock.inspect_image_pack(bytes(image), expected_alignment=12 - alignment)


@pytest.fixture(params=PROFILES, ids=lambda profile: profile.target)
def held_profile(request):
    profile = request.param
    source = card.default_stock_archive_path(profile.target)
    if source is None:
        pytest.skip("exact held target stock archive is absent in offline checkout")
    return profile, source


def test_refused_cli_target_keeps_its_specific_source_or_storage_reason(capsys):
    from dcent_toolbox.cli.commands import sdcard

    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers(dest="command"))
    args = parser.parse_args(["sdcard", "aml-burn", "am3-s19jpro-aml", "--output-format", "json"])
    args.func(args)
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "plan_refused_target_inputs_unheld"
    assert "seven-MTD" in result["refusal"]


def test_target_archive_member_and_embedded_identity(held_profile):
    profile, source = held_profile
    analysis, members = admit_stock_recovery(source, profile.target)
    assert analysis["canonical_target"] == profile.target
    assert analysis["source_sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
    assert analysis["image_pack_alignment"] == profile.alignment
    assert analysis["embedded_loader_sha256"] == profile.embedded_loader_sha256
    assert analysis["outer_loader_matches_embedded_loader"] == (profile.target == "am3-s21")
    assert analysis["burn_effects"] == {"erase_bootloader": True, "erase_flash": True, "automatic_reboot": True}
    assert not analysis["exact_physical_model_proven"] and not analysis["vendor_execution_performed"]
    assert not analysis["external_media_write_authorized"]
    for name, count, digest in profile.members:
        assert len(members[name]) == count
        assert hashlib.sha256(members[name]).hexdigest() == digest
    with pytest.raises(card.AmlSdBurnCardError):
        card.parse_ini_law(members[card.CARD_MEMBER_INI])
    assert card.parse_ini_law(members[card.CARD_MEMBER_INI], automatic_reboot=True)["common.reboot"] == "1"


@pytest.mark.usefixtures("inspect_stock_kits")
def test_sibling_archive_does_not_admit_by_shared_controller_or_loader(held_profile, tmp_path):
    profile, source = held_profile
    other = next(item for item in PROFILES if item.target != profile.target)
    plan = card.plan_aml_burn_card(other.target, source)
    assert not plan["admitted"] and plan["state"] == "plan_refused_stock_archive_admission"
    with pytest.raises(card.AmlSdBurnCardError):
        card.compose_aml_burn_card(plan, tmp_path / "never.img")
    assert not (tmp_path / "never.img").exists()


def test_generic_legacy_stock_loader_api_keeps_its_exact_s19xp_scope(held_profile):
    _profile, source = held_profile
    with pytest.raises(stock.AmlogicStockSdError):
        stock.read_verified_stock_loader(source)


@pytest.mark.usefixtures("inspect_stock_kits")
def test_card_keeps_original_vendor_inputs_and_reboot_policy(held_profile, tmp_path):
    profile, source = held_profile
    plan = card.plan_aml_burn_card(profile.target, source)
    assert plan["admitted"] and plan["install_mode"]["reboot"] is True
    assert plan["install_mode"]["dcent_payload_burned_by_window"] is False
    result = card.compose_aml_burn_card(plan, tmp_path / "stock.img")
    assert result["verification"]["ini_law"]["common.reboot"] == "1"
    assert result["burn_effects"]["automatic_reboot"] is True
    members = card.parse_fat16_members(Path(result["output"]).read_bytes())
    with zipfile.ZipFile(source) as archive:
        for name, _count, _digest in profile.members:
            assert members[name] == archive.read(profile.root + name)
    readme = members[card.CARD_MEMBER_README].decode()
    assert "AUTOMATICALLY REBOOTS" in readme and "reboot=1" in readme
    assert "FULL FLASH ERASE" in readme and "STOCK restore" in readme
    assert "separately admitted" in readme and "reboot=0" not in readme
    # A generic no-reboot verifier may not silently accept this recipe.
    assert card.verify_aml_burn_card(result["output"], result["members"])["state"] == "card_refused"


@pytest.mark.usefixtures("inspect_stock_kits")
def test_plan_cannot_suppress_original_automatic_reboot(held_profile, tmp_path):
    profile, source = held_profile
    plan = card.plan_aml_burn_card(profile.target, source)
    plan["burn_effects"]["automatic_reboot"] = False
    plan["install_mode"]["reboot"] = False
    with pytest.raises(card.AmlSdBurnCardError, match="erase/reboot"):
        card.compose_aml_burn_card(plan, tmp_path / "never.img")
    assert not (tmp_path / "never.img").exists()


@pytest.mark.usefixtures("inspect_stock_kits")
def test_target_aware_cli_default_plan_exposes_reboot(held_profile, capsys):
    profile, _source = held_profile
    from dcent_toolbox.cli.commands import sdcard

    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers(dest="command"))
    args = parser.parse_args(["sdcard", "aml-burn", profile.target, "--output-format", "json"])
    args.func(args)
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "plan_ready" and result["stock_profile"] == profile.key
    assert result["burn_effects"]["automatic_reboot"] is True


@pytest.mark.usefixtures("inspect_stock_kits")
def test_independent_mtools_reads_every_original_burn_input(held_profile, tmp_path):
    profile, source = held_profile
    mtype = shutil.which("mtype")
    if mtype is None:
        pytest.skip("mtools unavailable for independent complete input readback")
    output = tmp_path / "stock.img"
    result = card.compose_aml_burn_card(card.plan_aml_burn_card(profile.target, source), output)
    assert result["verification"]["state"] == "card_verified"
    for name, count, digest in profile.members:
        extracted = tmp_path / name
        with extracted.open("wb") as stream:
            command = subprocess.run([mtype, "-i", str(output) + "@@1048576", "::" + name],
                                     stdout=stream, stderr=subprocess.PIPE, timeout=30)
        assert command.returncode == 0, command.stderr
        assert extracted.stat().st_size == count
        assert hashlib.sha256(extracted.read_bytes()).hexdigest() == digest


@pytest.fixture
def original_t21():
    source = os.environ.get("DCENT_T21_OEM_RECOVERY_FIXTURE")
    if source is None:
        pytest.skip("requires the original Bitmain March 2024 ZIP")
    return Path(source)


@pytest.mark.usefixtures("inspect_stock_kits")
def test_original_t21_admits_through_normal_stock_card_cli(original_t21, tmp_path, capsys):
    from dcent_toolbox.cli.commands import sdcard

    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers(dest="command"))
    output = tmp_path / "t21-original-stock.img"
    args = parser.parse_args(["sdcard", "aml-burn", "am3-t21", "--stock-archive", str(original_t21),
                              "--output", str(output), "--output-format", "json"])
    args.func(args)
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["state"] == "card_image_composed_and_verified"
    assert receipt["stock_profile"] == T21_OEM_PROFILE.key
    assert receipt["stock_source_sha256"] == T21_OEM_PROFILE.archive_sha256
    assert receipt["image_pack_alignment"] == 8 and not receipt["outer_loader_matches_embedded_loader"]
    assert receipt["verification"]["state"] == "card_verified"
    assert receipt["burn_effects"] == {"erase_bootloader": True, "erase_flash": True, "automatic_reboot": True}
    assert receipt["install_mode"]["dcent_payload_burned_by_window"] is False
    assert receipt["burn_execution_witnessed_on_fleet"] is False
    assert profile_for_target("am3-t21").alignment == 4

    members = card.parse_fat16_members(output.read_bytes())
    with zipfile.ZipFile(original_t21) as archive:
        for name, size, digest in T21_OEM_PROFILE.members:
            assert members[name] == archive.read(T21_OEM_PROFILE.root + name)
            assert len(members[name]) == size and hashlib.sha256(members[name]).hexdigest() == digest


@pytest.mark.usefixtures("inspect_stock_kits")
def test_original_t21_rejects_sibling_or_changed_ordinary_archive(original_t21, tmp_path):
    assert not card.plan_aml_burn_card("am3-s21", original_t21)["admitted"]
    changed = tmp_path / original_t21.name
    shutil.copyfile(original_t21, changed)
    with changed.open("r+b") as stream:
        byte = stream.read(1)
        stream.seek(0)
        stream.write(bytes((byte[0] ^ 1,)))
    plan = card.plan_aml_burn_card("am3-t21", changed)
    assert not plan["admitted"] and plan["state"] == "plan_refused_stock_archive_admission"
