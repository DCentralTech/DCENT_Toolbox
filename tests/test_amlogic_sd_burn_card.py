# SPDX-License-Identifier: GPL-3.0-only
"""Amlogic vendor-window SD auto-burn card composer tests (SD-ADV-C1 rail).

Corpus-backed tests skip when the held Bitmain stock archive is absent
(the same offline-checkout convention as test_amlogic_stock_sd.py); the
parser/ini-law/target-matrix/CLI tests below them run everywhere.
"""
from __future__ import annotations

import hashlib
import json
import shlex
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from tests.amlogic_kit_inspection import S19XP_CONFIRMATION, WITHDRAWN, inspect_stock_kits
from dcent_toolbox.core.amlogic_stock_recovery_profiles import profile_for_target

from dcent_toolbox.core import amlogic_sd_burn_card as card
from dcent_toolbox.core.amlogic_sd_burn_card import (
    AmlSdBurnCardError,
    AML_BURN_CARD_TARGETS,
    CARD_MEMBER_INI,
    CARD_MEMBER_LOADER,
    CARD_MEMBER_MANIFEST,
    CARD_MEMBER_PACKAGE,
    CARD_MEMBER_README,
    INI_LAW,
    STOCK_INI_SHA256,
    build_card_image_bytes,
    canonical_aml_burn_target,
    compose_aml_burn_card,
    operator_readme,
    parse_fat16_members,
    parse_ini_law,
    plan_aml_burn_card,
    verify_aml_burn_card,
)


@pytest.fixture(scope="module")
def held_source():
    # Optional local held-asset proof, never a downloader or fabricated donor.
    # S22-6: one resolution law — the producer's own lookup (env override,
    # content-marked checkout root, main-checkout fallback for linked
    # worktrees where the gitignored corpus does not ride).
    located = card.default_stock_archive_path()
    if located is None:
        pytest.skip("exact proprietary Bitmain archive not present in this offline checkout")
    return located


# ── corpus-backed: the compose→verify round-trip per holdable target ─────────

HOLDABLE = ["am3-s19xp", *WITHDRAWN]
REFUSED = [spec.canonical for spec in AML_BURN_CARD_TARGETS if not spec.admitted and spec.canonical not in WITHDRAWN]


def _source_for_target(legacy_source, target):
    if target == "am3-s19xp":
        return legacy_source
    source = card.default_stock_archive_path(target)
    if source is None:
        pytest.skip("exact target stock recovery archive absent from offline checkout")
    return source


@pytest.mark.usefixtures("inspect_stock_kits")
@pytest.mark.parametrize("target", HOLDABLE)
def test_compose_verify_round_trip_per_holdable_target(held_source, tmp_path, target):
    plan = plan_aml_burn_card(target, _source_for_target(held_source, target))
    assert plan["state"] == "plan_ready" and plan["admitted"] is True
    assert plan["exact_physical_model_proven"] is False  # honesty carried
    assert plan["install_mode"]["dcent_payload_burned_by_window"] is False
    assert plan["install_mode"]["erase_flash"] is True
    assert plan["burn_execution_witnessed_on_fleet"] is False
    assert plan["device_contact"] == "none"

    out = tmp_path / "card.img"
    result = compose_aml_burn_card(plan, out, **S19XP_CONFIRMATION)
    assert result["state"] == "card_image_composed_and_verified"
    assert result["verification"]["state"] == "card_verified"
    assert set(result["verification"]["members"]) == {
        CARD_MEMBER_INI, CARD_MEMBER_LOADER, CARD_MEMBER_PACKAGE,
        CARD_MEMBER_MANIFEST, CARD_MEMBER_README,
    }
    # The burn slots ride the vendor-window slot; docs ride their own.
    slots = {name: pin["slot"] for name, pin in result["members"].items()}
    assert slots[CARD_MEMBER_INI] == "vendor-burn-window"
    assert slots[CARD_MEMBER_LOADER] == "vendor-burn-window"
    assert slots[CARD_MEMBER_PACKAGE] == "vendor-burn-window"
    assert slots[CARD_MEMBER_MANIFEST] == "operator-documentation"
    # Independent re-verify from a fresh read of the file.
    again = verify_aml_burn_card(out, result["members"],
                                automatic_reboot=plan["burn_effects"]["automatic_reboot"])
    assert again["state"] == "card_verified"
    # Sidecar manifest present and JSON-parseable.
    sidecar = json.loads(Path(result["sidecar"]).read_text(encoding="utf-8"))
    assert sidecar["image_sha256"] == result["image_sha256"]
    assert sidecar["install_mode"]["destructive"] is True


@pytest.mark.usefixtures("inspect_stock_kits")
@pytest.mark.parametrize("target", HOLDABLE)
def test_composed_card_is_deterministic(held_source, tmp_path, target):
    plan = plan_aml_burn_card(target, _source_for_target(held_source, target))
    first, second = tmp_path / "a.img", tmp_path / "b.img"
    r1 = compose_aml_burn_card(plan, first, **S19XP_CONFIRMATION)
    r2 = compose_aml_burn_card(plan, second, **S19XP_CONFIRMATION)
    assert r1["image_sha256"] == r2["image_sha256"]
    assert hashlib.sha256(first.read_bytes()).hexdigest() == r1["image_sha256"]


def test_composed_ini_matches_vendor_ini_law(held_source, tmp_path):
    plan = plan_aml_burn_card("am3-s19xp", held_source)
    out = tmp_path / "card.img"
    result = compose_aml_burn_card(plan, out, **S19XP_CONFIRMATION)
    members = parse_fat16_members(out.read_bytes())
    ini = members[CARD_MEMBER_INI]
    # The composed ini is the held vendor recipe byte-exact...
    assert hashlib.sha256(ini).hexdigest() == STOCK_INI_SHA256
    # ...and its key=value law is exactly the pinned vendor law.
    assert parse_ini_law(ini) == INI_LAW
    assert INI_LAW == {
        "common.erase_bootloader": "1",
        "common.erase_flash": "1",
        "common.reboot": "0",
        "burn_ex.package": "aml_upgrade_package_enc.img",
    }


def test_composed_loader_and_package_are_the_held_vendor_bytes(
    held_source, tmp_path
):
    plan = plan_aml_burn_card("am3-s19xp", held_source)
    out = tmp_path / "card.img"
    result = compose_aml_burn_card(plan, out, **S19XP_CONFIRMATION)
    members = parse_fat16_members(out.read_bytes())
    # Loader = the exact object every VNish SD card's LFS pointer resolves to.
    assert (
        hashlib.sha256(members[CARD_MEMBER_LOADER]).hexdigest()
        == "5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691"
    )
    assert len(members[CARD_MEMBER_LOADER]) == 818688
    # Package = the held Bitmain stock image (never an authored one).
    assert (
        hashlib.sha256(members[CARD_MEMBER_PACKAGE]).hexdigest()
        == "3279fe28bbec1a23264175515663795f69ec4e68922420673ed5e9fc3d256819"
    )
    assert result["members"][CARD_MEMBER_PACKAGE]["bytes"] == 25188536


def test_readme_carries_the_two_step_operator_instructions(held_source):
    plan = plan_aml_burn_card("am3-s19xp", held_source)
    text = operator_readme(plan)
    assert "FULL FLASH ERASE" in text
    assert "dcent sdcard write" in text and "dd if=" in text
    assert "insert the card" in text
    assert "rootfs-window" in text  # the post-install DCENT application step
    assert "bitmain_usb_switch" in text  # the post-2025 disabled-handler gate


# ── corpus-backed: refusals ──────────────────────────────────────────────────

@pytest.mark.parametrize("target", REFUSED)
def test_unheld_targets_refuse_with_the_acquisition_requirement(
    held_source, target
):
    plan = plan_aml_burn_card(target, held_source)
    assert plan["state"] == "plan_refused_target_inputs_unheld"
    assert plan["admitted"] is False
    assert "no held model-matched Bitmain stock burn package" in plan["refusal"]
    assert "network rootfs-window" in plan["reroute"]
    with pytest.raises(AmlSdBurnCardError):
        compose_aml_burn_card(plan, Path("/tmp/never-created.img"))


def test_unknown_target_refuses():
    with pytest.raises(AmlSdBurnCardError, match="unknown AML burn-card target"):
        canonical_aml_burn_target("am3-zz9")


def test_tampered_stock_archive_refuses_before_output(held_source, tmp_path):
    raw = held_source.read_bytes()
    source = tmp_path / "tampered-stock.zip"
    source.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    plan = plan_aml_burn_card("am3-s19xp", source)
    assert plan["state"] == "plan_refused_stock_archive_admission"
    assert plan["admitted"] is False


def test_missing_stock_archive_refuses_with_lookup_hint(held_source, tmp_path):
    plan = plan_aml_burn_card("am3-s19xp", tmp_path / "absent.zip")
    assert plan["state"] == "plan_refused_stock_archive_unheld"
    assert "--stock-archive" in plan["refusal"]


def test_unadmitted_capsule_blocks_compose(held_source, tmp_path):
    plan = plan_aml_burn_card(
        "am3-s19xp", held_source, capsule=tmp_path / "some-capsule.tar"
    )
    row = plan["post_install_payload"]
    assert row["requested"] is True and row["state"] != "payload_admitted"
    assert row["rides"] == "post-install-only"  # never the burn slot
    with pytest.raises(AmlSdBurnCardError, match="did not admit"):
        compose_aml_burn_card(plan, tmp_path / "nope.img", **S19XP_CONFIRMATION)
    assert not (tmp_path / "nope.img").exists()


def test_compose_refuses_existing_output_and_leaves_it_untouched(
    held_source, tmp_path
):
    plan = plan_aml_burn_card("am3-s19xp", held_source)
    out = tmp_path / "exists.img"
    out.write_bytes(b"preexisting")
    with pytest.raises(AmlSdBurnCardError, match="exclusive create"):
        compose_aml_burn_card(plan, out, **S19XP_CONFIRMATION)
    assert out.read_bytes() == b"preexisting"


def test_compose_refuses_device_namespace_output(held_source):
    plan = plan_aml_burn_card("am3-s19xp", held_source)
    with pytest.raises(AmlSdBurnCardError, match="device namespace"):
        compose_aml_burn_card(plan, Path("/dev/sdz-card.img"), **S19XP_CONFIRMATION)


def test_verify_detects_tampered_card_bytes(held_source, tmp_path):
    plan = plan_aml_burn_card("am3-s19xp", held_source)
    out = tmp_path / "card.img"
    result = compose_aml_burn_card(plan, out, **S19XP_CONFIRMATION)
    tampered = bytearray(out.read_bytes())
    tampered[2048 * 512 + 100_000] ^= 0xFF  # inside the loader's data area
    bad = tmp_path / "bad.img"
    bad.write_bytes(bytes(tampered))
    report = verify_aml_burn_card(bad, result["members"])
    assert report["state"] in ("card_refused", "card_refused_structure")
    assert report["failures"]


# ── corpus-less: the ini law parser ──────────────────────────────────────────

def _synthetic_ini(common=None, package="aml_upgrade_package_enc.img") -> bytes:
    values = {
        "erase_bootloader": "1",
        "erase_flash": "1",
        "reboot": "0",
    }
    values.update(common or {})
    lines = [
        b";Amlogic sdcard burning configure script",
        b";\xb2\xe2\xca\xd4 comments may carry GBK bytes",
        b"[common]",
        f"erase_bootloader    ={values['erase_bootloader']}".encode(),
        f"erase_flash         ={values['erase_flash']}".encode(),
        f"reboot              ={values['reboot']}".encode(),
        b"",
        b";package will filled by sdacard burning tool",
        b"[burn_ex]",
        f"package     ={package}".encode(),
        b"",
    ]
    return b"\n".join(lines)


def test_parse_ini_law_accepts_the_vendor_shape_with_gbk_comments():
    assert parse_ini_law(_synthetic_ini()) == INI_LAW


@pytest.mark.parametrize(
    "mutation",
    [
        {"common": {"erase_flash": "0"}},  # refuses a non-destructive recipe
        {"common": {"reboot": "1"}},  # refuses auto-reboot
        {"package": "dcent_own.img"},  # refuses a non-vendor package pointer
    ],
)
def test_parse_ini_law_refuses_divergent_recipes(mutation):
    with pytest.raises(AmlSdBurnCardError):
        parse_ini_law(_synthetic_ini(**mutation))


def test_parse_ini_law_refuses_foreign_sections_and_shapes():
    with pytest.raises(AmlSdBurnCardError, match="outside the vendor law"):
        parse_ini_law(_synthetic_ini() + b"[evil]\nkey=1\n")
    with pytest.raises(AmlSdBurnCardError, match="not key=value"):
        parse_ini_law(b"[common]\njust text\n")
    with pytest.raises(AmlSdBurnCardError, match="not ASCII"):
        parse_ini_law(b"[common]\nerase_flash =\xc4\x01\n")


# ── corpus-less: FAT16 card writer/reader round-trip ─────────────────────────

def test_card_image_round_trip_synthetic_members():
    members = {
        "aml_sdc_burn.ini": _synthetic_ini(),
        "aml_sdc_burn.UBOOT.ENC": bytes(range(256)) * 4096,  # 1 MiB multi-cluster
        "DCENT-AML-BURN-README.txt": b"two-step operator instructions\n",
    }
    image = build_card_image_bytes(members)
    parsed = parse_fat16_members(image)
    assert parsed == members


def test_card_writer_refuses_zero_length_members():
    # The shared writer drops empty members silently; this composer refuses.
    with pytest.raises(AmlSdBurnCardError, match="zero-length"):
        build_card_image_bytes({"empty.dat": b""})


def test_card_image_lfn_names_round_trip():
    long_name = "dcent-a-really-long-capsule-member-name.tar.gz"
    image = build_card_image_bytes({long_name: b"payload"})
    assert parse_fat16_members(image)[long_name] == b"payload"


def _fat16_root_records(image):
    base = 2048 * 512
    reserved = struct.unpack_from("<H", image, base + 14)[0]
    fat_sectors = struct.unpack_from("<H", image, base + 22)[0]
    root_entries = struct.unpack_from("<H", image, base + 17)[0]
    root_offset = base + (reserved + 2 * fat_sectors) * 512
    records = []
    for offset in range(root_offset, root_offset + root_entries * 32, 32):
        if image[offset] == 0:
            break
        records.append(offset)
    return records


@pytest.mark.parametrize("damage", [
    "missing-last", "duplicate-last", "reversed", "zero-ordinal",
    "reserved-ordinal-bit", "wrong-type", "nonzero-cluster",
    "wrong-lfn-checksum", "wrong-short-checksum", "missing-first",
    "bad-padding", "orphan",
])
def test_card_verifier_refuses_malformed_boot_filename_chains(tmp_path, damage):
    payload = _synthetic_ini()
    image = bytearray(build_card_image_bytes({CARD_MEMBER_INI: payload}, 8 * 1024 * 1024))
    records = _fat16_root_records(image)
    lfn = [offset for offset in records if image[offset + 11] == 0x0F]
    short = next(offset for offset in records if image[offset + 11] == 0x20)
    assert len(lfn) == 2
    if damage == "missing-last":
        image[lfn[0]] &= ~0x40
    elif damage == "duplicate-last":
        image[lfn[1]] |= 0x40
    elif damage == "reversed":
        first, second = lfn
        image[first:first + 32], image[second:second + 32] = (
            image[second:second + 32], image[first:first + 32]
        )
    elif damage == "zero-ordinal":
        image[lfn[1]] = 0
    elif damage == "reserved-ordinal-bit":
        image[lfn[0]] |= 0x20
    elif damage == "wrong-type":
        image[lfn[0] + 12] = 1
    elif damage == "nonzero-cluster":
        image[lfn[0] + 26] = 1
    elif damage == "wrong-lfn-checksum":
        image[lfn[1] + 13] ^= 1
    elif damage == "wrong-short-checksum":
        image[short] ^= 1
    elif damage == "missing-first":
        image[lfn[1]:lfn[1] + 32] = image[short:short + 32]
        image[short:short + 32] = bytes(32)
    elif damage == "bad-padding":
        # Three characters, then NUL, then FFFF padding in the highest slot.
        image[lfn[0] + 7:lfn[0] + 9] = b"X\x00"
    elif damage == "orphan":
        image[short:short + 32] = bytes(32)
    path = tmp_path / "damaged.img"
    path.write_bytes(image)
    proof = verify_aml_burn_card(path, {
        CARD_MEMBER_INI: {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    })
    assert proof["state"] == "card_refused_structure"
    assert "LFN" in "; ".join(proof["failures"])


def test_card_reader_preserves_full_width_short_names():
    members = {"FILENAME.EXT": b"full-width", "SHORT.BIN": b"short", "NOEXT": b"no-ext"}
    assert parse_fat16_members(build_card_image_bytes(members, 8 * 1024 * 1024)) == members


def test_card_reader_joins_surrogate_pair_across_lfn_records():
    name = "a" * 12 + "\U0001f642" + ".bin"
    members = {name: b"valid-utf16"}
    assert parse_fat16_members(build_card_image_bytes(members, 8 * 1024 * 1024)) == members


def test_card_boot_name_failure_agrees_with_independent_mtools(tmp_path):
    mtype = shutil.which("mtype")
    if mtype is None:
        pytest.skip("mtools unavailable for independent FAT-consumer control")
    payload = _synthetic_ini()
    image = bytearray(build_card_image_bytes({CARD_MEMBER_INI: payload}, 8 * 1024 * 1024))
    path = tmp_path / "loader-name.img"
    path.write_bytes(image)
    argv = [mtype, "-i", str(path) + "@@1048576", "::" + CARD_MEMBER_INI]
    clean = subprocess.run(argv, capture_output=True, timeout=15)
    assert clean.returncode == 0 and clean.stdout == payload
    lfn = next(offset for offset in _fat16_root_records(image) if image[offset + 11] == 0x0F)
    image[lfn] &= ~0x40
    path.write_bytes(image)
    broken = subprocess.run(argv, capture_output=True, timeout=15)
    assert broken.returncode != 0 and broken.stdout == b""
    with pytest.raises(AmlSdBurnCardError, match="LAST_LONG_ENTRY"):
        parse_fat16_members(image)


def test_card_reader_refuses_structural_damage():
    image = bytearray(build_card_image_bytes({"file.bin": b"x" * 100_000}))
    image[510] = 0x00  # MBR signature
    with pytest.raises(AmlSdBurnCardError, match="MBR signature"):
        parse_fat16_members(bytes(image))

    image = bytearray(build_card_image_bytes({"file.bin": b"x" * 100_000}))
    image[2048 * 512 + 12] = 0x04  # non-512 bytes/sector
    with pytest.raises(AmlSdBurnCardError, match="bytes-per-sector"):
        parse_fat16_members(bytes(image))

    image = bytearray(build_card_image_bytes({"file.bin": b"x" * 100_000}))
    # Diverge the second FAT copy.
    fat_offset = 2048 * 512 + 512
    fat_size = struct.unpack_from("<H", image, 2048 * 512 + 22)[0]
    image[fat_offset + fat_size * 512 + 8] ^= 0xFF
    with pytest.raises(AmlSdBurnCardError, match="two FAT copies differ"):
        parse_fat16_members(bytes(image))


def test_card_writer_refuses_oversized_members():
    with pytest.raises(AmlSdBurnCardError, match="exceed the FAT16 data area"):
        build_card_image_bytes({"huge.bin": b"\0" * (32 * 1024 * 1024)})


# ── corpus-less: the target matrix and honesty vocabulary ────────────────────

def test_target_matrix_covers_the_public_amlogic_set(tmp_path, monkeypatch):
    canonical = {row["target"] for row in card.aml_burn_target_matrix()}
    assert {
        "am3-s21", "am3-s21pro", "am3-s19k", "am3-s19jpro-aml",
        "am3-s19jproplus", "am3-s19xp",
    } <= canonical
    admitted = [row for row in card.aml_burn_target_matrix() if row["admitted"]]
    assert [row["target"] for row in admitted] == ["am3-s19xp"]

    def unexpected_write(*args, **kwargs):
        pytest.fail("withdrawn route reached the image or sidecar writer")

    monkeypatch.setattr(card, "_write_exclusive", unexpected_write)
    s19xp = {"target": "am3-s19xp", "admitted": True, "state": "plan_ready"}
    for field in S19XP_CONFIRMATION:
        incomplete = {key: value for key, value in S19XP_CONFIRMATION.items() if key != field}
        with pytest.raises(AmlSdBurnCardError, match="--accept-s19xp-stock-erase"):
            compose_aml_burn_card(s19xp, tmp_path / "unconfirmed.img", **incomplete)
    for target, aliases in WITHDRAWN.items():
        profile = profile_for_target(target)
        source = card.default_stock_archive_path(target) or tmp_path / Path(profile.relative_path).name
        for alias in aliases:
            spec = canonical_aml_burn_target(alias)
            assert spec.canonical == target and spec.admitted is False
            plan = plan_aml_burn_card(alias, source)
            assert plan["state"] == "plan_refused_vendor_recovery_only"
            assert plan["external_media_write_authorized"] is False
            assert plan["vendor_execution_performed"] is False and plan["device_contact"] == "none"
            assert "vendor SD/USB recovery" in plan["reroute"]
            stale = dict(plan, target=alias, state="plan_ready", admitted=True,
                         stock_archive_path=str(source), stock_profile=profile.key,
                         stock_source_sha256=profile.archive_sha256)
            for supplied in (plan, stale):
                with pytest.raises(AmlSdBurnCardError, match="vendor SD/USB recovery"):
                    compose_aml_burn_card(supplied, tmp_path / "withdrawn.img", **S19XP_CONFIRMATION)
    assert list(tmp_path.iterdir()) == []


def test_otp_wall_statement_is_carried_not_burned():
    # The wall note names both the lock (platform-key-only burn) and the
    # honest alternative (stock burn + post-install network application).
    assert "platform-key-encrypted" in card.OTP_WALL_NOTE
    assert "post-install" in card.OTP_WALL_NOTE
    assert "BC-06" in card.OTP_WALL_NOTE  # the BOOT-CHAIN citation


def test_vendor_window_evidence_pins_the_target_independent_inputs():
    rows = {row["member"]: row for row in card.VENDOR_WINDOW_EVIDENCE}
    assert rows[CARD_MEMBER_INI]["target_independent"] is True
    assert rows[CARD_MEMBER_LOADER]["target_independent"] is True
    assert STOCK_INI_SHA256.startswith("a37b0bd7b0fd1442")


# ── CLI smoke ────────────────────────────────────────────────────────────────

def _run_cli(argv, capsys):
    import argparse

    from dcent_toolbox.cli.commands import sdcard as sdcard_cli

    parser = argparse.ArgumentParser(prog="dcent")
    subparsers = parser.add_subparsers(dest="command")
    sdcard_cli.register(subparsers)
    args = parser.parse_args(["sdcard", "aml-burn", *argv])
    args.func(args)
    return capsys.readouterr().out


def test_cli_list_matrix(capsys, tmp_path, monkeypatch):
    from dcent_toolbox.cli.commands import sdcard

    def unexpected_write(*args, **kwargs):
        pytest.fail("withdrawn CLI target reached the image, sidecar or external media writer")

    monkeypatch.setattr(card, "_write_exclusive", unexpected_write)
    monkeypatch.setattr(sdcard, "write_sdcard", unexpected_write)
    out = _run_cli(["--list", "--output-format", "json"], capsys)
    payload = json.loads(out)
    targets = {row["target"]: row["admitted"] for row in payload["targets"]}
    assert targets["am3-s19xp"] is True
    assert targets["am3-s21"] is False
    assert targets["am3-s21pro"] is False and targets["am3-t21"] is False
    for target, aliases in WITHDRAWN.items():
        source = card.default_stock_archive_path(target) or tmp_path / Path(profile_for_target(target).relative_path).name
        for alias in aliases:
            argv = [alias, "--stock-archive", str(source), "--output-format", "json"]
            plan = json.loads(_run_cli(argv, capsys))
            assert plan["state"] == "plan_refused_vendor_recovery_only" and plan["admitted"] is False
            result = json.loads(_run_cli([*argv, "--output", str(tmp_path / "withdrawn.img")], capsys))
            assert result["success"] is False and "vendor SD/USB recovery" in result["error"]
            text = _run_cli([alias, "--stock-archive", str(source), "--output", str(tmp_path / "withdrawn.img")], capsys)
            assert "dcent sdcard write" not in text and "dcent recovery amlogic-stock-card-readback" not in text
    assert list(tmp_path.iterdir()) == []


def test_cli_plan_without_corpus_archive_refuses_loudly(capsys, tmp_path):
    out = _run_cli(
        ["am3-s19xp", "--stock-archive", str(tmp_path / "absent.zip"),
         "--output-format", "json"],
        capsys,
    )
    payload = json.loads(out)
    assert payload["state"] == "plan_refused_stock_archive_unheld"


def test_cli_unknown_target_refuses(capsys):
    out = _run_cli(["am3-zz9", "--output-format", "json"], capsys)
    payload = json.loads(out)
    assert payload["success"] is False
    assert "unknown AML burn-card target" in payload["error"]


def test_cli_stock_card_handoff_quotes_exact_input_and_preserves_receipts(capsys, monkeypatch, tmp_path):
    archive = tmp_path / "owner's stock.zip"
    output = tmp_path / "copied [stock].img"
    pin = "1a" * 32
    report = {
        "output": str(output),
        "image_sha256": pin,
        "image_bytes": card.CARD_IMAGE_BYTES,
        "verification": {"state": "card_verified", "members": []},
        "sidecar": str(output) + ".json",
        "burn_effects": {"automatic_reboot": False},
    }

    def plan(target, source, *, capsule):
        assert target == "s19xp" and source == archive
        return {"post_install_payload": {"requested": capsule is not None}}

    def compose(_plan, destination, **confirmation):
        assert destination == output and confirmation == S19XP_CONFIRMATION
        return report

    monkeypatch.setattr(card, "plan_aml_burn_card", plan)
    monkeypatch.setattr(card, "compose_aml_burn_card", compose)
    argv = ["s19xp", "--stock-archive", str(archive), "--output", str(output),
            "--accept-s19xp-stock-erase", "--confirm-model", "S19 XP",
            "--confirm-board-revision", "fixture-rev-2"]
    text = _run_cli(argv, capsys)
    line, = (row for row in text.splitlines() if row.strip().startswith("dcent recovery "))
    assert shlex.split(line) == [
        "dcent", "recovery", "amlogic-stock-card-readback", str(output),
        "--board-target", "am3-s19xp", "--stock-archive", str(archive),
        "--expected-image-sha256", pin,
    ]
    assert "Keep the original receipt separately" in text
    assert text.index("amlogic-stock-card-readback") < text.index("dcent sdcard write")
    assert json.loads(_run_cli([*argv, "--output-format", "json"], capsys)) == report
    assert "amlogic-stock-card-readback" not in _run_cli([*argv, "--capsule", "other.tar"], capsys)


# ── S22-6: the default workspace-corpus lookup ───────────────────────────────


def test_s22_6_checkout_root_resolves_by_content_not_index():
    """The old parents[6] indexed one level ABOVE the repo — the default
    lookup never resolved on the canonical host (ADVERSARIAL-S22 S22-6,
    proven with the corpus present). The walk names the root by content."""
    root = card._checkout_root_from_module()
    assert root is not None
    assert (root / "projects").is_dir()
    assert (root / ".git").exists()  # a dir in the main checkout, a file in worktrees
    assert Path(card.__file__).resolve().is_relative_to(root)


def test_s22_6_named_workspace_root_resolves_first(tmp_path, monkeypatch):
    corpus = tmp_path / card._STOCK_ARCHIVE_RELATIVE
    corpus.parent.mkdir(parents=True)
    corpus.write_bytes(b"fixture archive")
    monkeypatch.setenv("DCENT_WORKSPACE_ROOT", str(tmp_path))
    assert card.default_stock_archive_path() == corpus


def test_s22_6_worktree_runs_fall_back_to_the_main_checkout_corpus(
        tmp_path, monkeypatch):
    """The corpus is gitignored and disk-only — it does not ride linked
    worktrees. A worktree run resolves the main checkout via the git
    common dir (the stock-busybox-harness pattern)."""
    main = tmp_path / "main"
    corpus = main / card._STOCK_ARCHIVE_RELATIVE
    corpus.parent.mkdir(parents=True)
    corpus.write_bytes(b"fixture archive")
    monkeypatch.delenv("DCENT_WORKSPACE_ROOT", raising=False)
    monkeypatch.setattr(card, "_checkout_root_from_module", lambda: tmp_path / "wt")
    monkeypatch.setattr(card, "_main_worktree_root", lambda root: main)
    assert card.default_stock_archive_path() == corpus


def test_s22_6_absent_corpus_returns_none_never_a_wrong_root_guess(
        tmp_path, monkeypatch):
    monkeypatch.setenv("DCENT_WORKSPACE_ROOT", str(tmp_path))  # corpus-less
    monkeypatch.setattr(card, "_checkout_root_from_module", lambda: tmp_path)
    monkeypatch.setattr(card, "_main_worktree_root", lambda root: None)
    assert card.default_stock_archive_path() is None


def test_cli_plan_and_compose_round_trip(held_source, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("DCENT_WORKSPACE_ROOT", str(held_source.parents[2]))
    plan_out = _run_cli(
        ["am3-s19xp", "--stock-archive", str(held_source),
         "--output-format", "json"],
        capsys,
    )
    assert json.loads(plan_out)["state"] == "plan_ready"

    assert "--accept-s19xp-stock-erase" in json.loads(plan_out)["compose_warning"]
    img = tmp_path / "cli-card.img"
    required = ["--accept-s19xp-stock-erase", "--confirm-model", "S19 XP",
                "--confirm-board-revision", "fixture-rev-2"]
    for incomplete in ([], required[1:], required[:1] + required[3:], required[:3],
                       [required[0], required[1], "S21", *required[3:]]):
        refusal = _run_cli(["am3-s19xp", "--stock-archive", str(held_source), "--output", str(img),
                            "--output-format", "json", *incomplete], capsys)
        assert json.loads(refusal)["success"] is False
        assert "--accept-s19xp-stock-erase" in json.loads(refusal)["error"]
        assert not img.exists() and not Path(str(img) + ".json").exists()
    compose_out = _run_cli(
        ["am3-s19xp", "--stock-archive", str(held_source),
         "--output", str(img), "--output-format", "json", *required],
        capsys,
    )
    payload = json.loads(compose_out)
    assert payload["state"] == "card_image_composed_and_verified"
    assert payload["verification"]["state"] == "card_verified"
    assert payload["operator_confirmation"] == {
        "accepted_full_flash_erase": True, "model": "S19 XP", "board_revision": "fixture-rev-2",
    }
    assert img.is_file() and img.stat().st_size == card.CARD_IMAGE_BYTES
    assert Path(payload["sidecar"]).is_file()


# ── ADVERSARIAL-S22 LOWs: the ini duplicate law + the sidecar contract ──────


def test_s22_7_duplicate_ini_keys_refuse_last_win_never_passes():
    """S22-7: a wrong-then-right duplicated key (final value matching the
    pin) used to pass on last-win dict semantics; duplicates refuse now —
    the vendor recipe pins each key exactly once."""
    with pytest.raises(AmlSdBurnCardError, match="duplicate ini key"):
        parse_ini_law(b"[common]\nerase_flash=0\nerase_flash=1\n")


def test_s22_9_sidecar_failure_takes_the_verified_image_with_it(
        held_source, tmp_path):
    """S22-9: the result contract is image AND verification AND sidecar.
    A stale sidecar without its image makes the exclusive sidecar create
    fail AFTER the image verified — the verified image must not survive
    the failure (the same cleanup the verify-failure path performs)."""
    plan = plan_aml_burn_card("am3-s19xp", held_source)
    assert plan["state"] == "plan_ready"
    output = tmp_path / "card.img"
    (tmp_path / "card.img.json").write_text("{}", encoding="utf-8")  # stale
    with pytest.raises(FileExistsError):
        compose_aml_burn_card(plan, output, **S19XP_CONFIRMATION)
    assert not output.exists()
    # The stale sidecar itself is left untouched (no clobber either).
    assert (tmp_path / "card.img.json").read_text(encoding="utf-8") == "{}"


# ── SD-ADV-M6: the storage-layout profile gate ───────────────────────────────


def test_m6_every_target_declares_a_known_storage_profile_and_rail_truth():
    card.validate_storage_profile_gate()
    by_target = {spec.canonical: spec for spec in AML_BURN_CARD_TARGETS}
    assert {t for t, s in by_target.items()
            if s.storage_profile == card.STORAGE_PROFILE_SEVEN_MTD} == {
        "am3-s19jpro-aml", "am3-s19jproplus",
    }, "the Classic seven-MTD class must be named, not inherited"
    # The admitted target honestly declares NO post-install DCENT writer.
    assert by_target["am3-s19xp"].post_install_dcent_rail is False
    # The matrix surfaces the storage rows for operator inspection.
    rows = {row["target"]: row for row in card.aml_burn_target_matrix()}
    assert rows["am3-s19xp"]["storage_profile"] == card.STORAGE_PROFILE_VENDOR_PACKAGE
    assert rows["am3-s19jpro-aml"]["post_install_dcent_rail"] is False


def test_m6_seven_mtd_refusals_name_the_storage_incompatibility():
    for target in ("am3-s19jpro-aml", "am3-s19jproplus"):
        spec = canonical_aml_burn_target(target)
        assert spec.admitted is False
        assert "seven-MTD" in spec.refusal and "mtd5=config" in spec.refusal
        assert "six-MTD mtd5 writer is incompatible" in spec.refusal


def test_m6_gate_refuses_undeclared_or_lying_registrations():
    good = canonical_aml_burn_target("am3-s19xp")
    import dataclasses
    with pytest.raises(AmlSdBurnCardError, match="unknown storage profile"):
        card.validate_storage_profile_gate(
            (dataclasses.replace(good, storage_profile="guess"),))
    with pytest.raises(AmlSdBurnCardError, match="explicit Boolean"):
        card.validate_storage_profile_gate(
            (dataclasses.replace(good, post_install_dcent_rail=None),))
    with pytest.raises(AmlSdBurnCardError, match="seven-MTD"):
        card.validate_storage_profile_gate((
            dataclasses.replace(
                good, canonical="am3-s19jpro-aml",
                storage_profile=card.STORAGE_PROFILE_SEVEN_MTD,
                admitted=True, post_install_dcent_rail=True),))


def test_m6_plan_carries_the_storage_rows_and_honest_post_install_step(tmp_path):
    # Storage rows are target facts: they ride EVERY plan result, including
    # the missing-archive refusal, so the layout is never hidden behind
    # corpus availability.
    plan = plan_aml_burn_card("am3-s19xp", tmp_path / "absent.zip")
    assert plan["admitted"] is False
    assert plan["storage_profile"] == card.STORAGE_PROFILE_VENDOR_PACKAGE
    assert plan["post_install_dcent_rail_admitted"] is False
    assert "DETECT_ONLY" in plan["post_install_rail_note"]
    refused = plan_aml_burn_card("am3-s19jpro-aml", tmp_path / "absent.zip")
    assert refused["storage_profile"] == card.STORAGE_PROFILE_SEVEN_MTD
    assert "seven-MTD" in refused["refusal"]
