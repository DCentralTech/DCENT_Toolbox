"""Actual C43 candidates, independent corruption gates and preserved SD data."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import c43_native_image as media, sd_first_install

PUBLIC_KEY = b"ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))) + b" fixture-public-only\n"


@pytest.fixture(scope="module")
def samples():
    workspace = Path(__file__).resolve().parents[3]
    candidates = (workspace / "projects/dcentos/output/c43-checkpoint15-reviewed-v1",
                  Path("/root/dcent-beta-c43-checkpoint15-cards-v1"))
    base = next((path for path in candidates if all((path/target/"dcentos-sd.img").is_file() for target in media.TARGETS)), None)
    if base is None: pytest.skip("held exact reviewed C43 checkpoint15 cards unavailable in standalone checkout")
    return {target: base/target/"dcentos-sd.img" for target in media.TARGETS}


def rec(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def manifest(path):
    return json.loads(Path(str(path)+".manifest.json").read_text())


def clone(source, directory):
    image = directory/"dcentos-sd.img"
    shutil.copyfile(source, image)
    shutil.copyfile(Path(str(source)+".manifest.json"), Path(str(image)+".manifest.json"))
    return image


def partition(path, index):
    start, count, _ = media.PARTITIONS[index]
    with path.open("rb") as stream:
        stream.seek(start*512)
        return stream.read(count*512)


def replace_partition(path, index, raw, *, rehash=False, records=None):
    start, count, _ = media.PARTITIONS[index]
    assert len(raw) == count*512
    with path.open("r+b") as stream: stream.seek(start*512); stream.write(raw)
    if rehash:
        data = manifest(path)
        data["image_sha256"] = rec(path.read_bytes())["sha256"]
        data["artifacts"].update(records or {})
        Path(str(path)+".manifest.json").write_text(json.dumps(data), encoding="utf-8")


def command(*args):
    if not shutil.which(str(args[0])): pytest.skip("offline filesystem fixture tool unavailable: "+str(args[0]))
    subprocess.run([str(arg) for arg in args], check=True, capture_output=True)


def test_stock_ramdisk_fallback_is_pinned_absent_not_silent():
    """SD-ADV-M5: no ramdisk rides the C43 card; the divergence is recorded.

    The stock nandboot_sd fallback fatloads a ramdisk our media never
    carries (root is partition 2 by design); the law lives on BOOT_NAMES and
    the validation result states it instead of hiding it.
    """
    assert "uramdisk.image.gz" not in media.BOOT_NAMES
    assert not any("ramdisk" in name for name in media.BOOT_NAMES)
    assert media.STOCK_RAMDISK_FALLBACK == "intentionally_absent_root_is_mmcblk0p2"


def test_boot_fat_serial_helper_reads_offset67_and_degenerate_volume_refused(tmp_path):
    """SD-ADV-L2: the VBR serial is surfaced/claim-checked, never pinned."""
    assert media.boot_fat_serial(b"\0"*67 + b"\x39\x4a\xee\xb0" + b"\0"*441) == "0xb0ee4a39"
    with pytest.raises(ValueError, match="boot sector required"):
        media.boot_fat_serial(b"\0"*64)
    mkfs = shutil.which("mkfs.fat") or shutil.which("mkfs.vfat")
    if mkfs is None or not shutil.which("mcopy"):
        pytest.skip("real FAT formatter unavailable")
    fat = tmp_path/"boot.vfat"
    subprocess.run([mkfs, "--invariant", "-F", "32", "-n", "DCENT_C43", "-C", str(fat), "65536"],
                   check=True, capture_output=True)
    raw = fat.read_bytes()
    assert media.boot_fat_serial(raw) == "0x1234abcd"
    # The serial gate precedes the boot-file closure: a valid labeled volume
    # with a serial passes the gate (and fails on missing boot files), while
    # a zeroed serial volume is refused by the gate itself.
    with pytest.raises(ValueError, match="complete exact C43 boot files"):
        media.fat32_files(raw)
    zeroed = bytearray(raw)
    zeroed[67:71] = b"\0\0\0\0"
    with pytest.raises(ValueError, match="no VBR serial"):
        media.fat32_files(bytes(zeroed))


@pytest.mark.parametrize("target", sorted(media.TARGETS))
def test_actual_full_candidate_has_independent_boot_root_runtime_qualification(samples, target):
    value = media.validate_native_c43_image(samples[target], target)
    assert value["qualified_full_candidate"] is True and value["independent_boot_and_root_verified"]
    assert value["runtime"] == media.REVIEWED_RUNTIME_PINS and value["data_uuid"] == media.DATA_UUIDS[target]
    assert value["release_authentication_verified"] is False and value["physical_qualification"] == "pending"
    assert value["nand_writes"] is False and value["device_contact"] == "none"
    assert value["stock_ramdisk_fallback"] == media.STOCK_RAMDISK_FALLBACK
    assert value["boot_fat_serial"] == media.boot_fat_serial(partition(samples[target], 0))
    wrong = next(name for name in media.TARGETS if name != target)
    with pytest.raises(ValueError, match="selected route"):
        media.validate_native_c43_image(samples[target], wrong)


def test_manifest_uuid_and_serial_claims_are_bound_to_inspection(samples, tmp_path):
    """SD-ADV-L1/L2: a manifest may omit the identity fields (historical
    checkpoint manifests do), but any UUID or FAT serial it CLAIMS must
    equal independent inspection."""
    for field, claimed in (("root_uuid", "00000000-0000-0000-0000-000000000000"),
                           ("data_uuid", media.DATA_UUIDS["am1-s9k"]),
                           ("boot_fat_serial", "0xdeadbeef")):
        path = clone(samples["am1-s9se"], tmp_path)
        data = manifest(path)
        data[field] = claimed
        Path(str(path)+".manifest.json").write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(ValueError, match="differs from independent inspection"):
            media.validate_native_c43_image(path, "am1-s9se")


@pytest.mark.parametrize("target", sorted(media.TARGETS))
@pytest.mark.parametrize("operation", ["prepare", "recovery"])
def test_actual_regular_file_preparation_and_recovery_are_byte_exact_and_no_clobber(samples, tmp_path, target, operation):
    source = samples[target]
    value = media.prepare_c43_media(source, target, operation=operation, output=tmp_path/"prepared")
    assert value["qualified_full_candidate"] and value["state"] == "new_sd_candidate_prepared"
    assert rec(Path(value["output_image"]).read_bytes())["sha256"] == manifest(source)["image_sha256"]
    assert Path(str(Path(value["output_image"]))+".manifest.json").read_bytes() == Path(str(source)+".manifest.json").read_bytes()
    with pytest.raises(ValueError, match="existing images are preserved"):
        media.prepare_c43_media(source, target, output=tmp_path/"prepared")


def test_candidate_metadata_cannot_replace_reviewed_root_authority(samples, tmp_path, monkeypatch):
    monkeypatch.setattr(media, "REVIEWED_ROOT_PINS", {})
    value = media.validate_native_c43_image(samples["am1-s9se"], "am1-s9se")
    assert value["independent_boot_and_root_verified"] and not value["qualified_full_candidate"]
    with pytest.raises(ValueError, match="reviewed current native"):
        media.prepare_c43_media(samples["am1-s9se"], "am1-s9se", output=tmp_path/"refused")
    assert not (tmp_path/"refused").exists()
    result = sd_first_install.plan_sd_first_install("am1-s9se", payload_path=samples["am1-s9se"], dry_run=True)
    assert result["sd_first_state"] == "payload_invalid" and "qualified_full_candidate=true" in result["message"]


@pytest.mark.parametrize("qualified", [None, False, "true", 1])
def test_first_install_requires_exact_boolean_qualification_before_writer(monkeypatch, tmp_path, qualified):
    image = tmp_path / "candidate.img"
    image.touch()
    image.with_suffix(".img.manifest.json").write_text(json.dumps({"schema": media.SCHEMA}))
    monkeypatch.setattr(sd_first_install, "validate_native_c43_image", lambda *args: {"qualified_full_candidate": qualified})
    def forbidden(*args, **kwargs): raise AssertionError("no device writer may run")
    monkeypatch.setattr(sd_first_install, "write_sdcard", forbidden)
    result = sd_first_install.plan_sd_first_install("am1-s9k", payload_path=image, device="fixture", dry_run=False, yes=True)
    assert result["sd_first_state"] == "payload_invalid" and "qualified_full_candidate=true" in result["message"]


def test_rehashed_startup_corruption_is_independently_refused(samples, tmp_path):
    path = clone(samples["am1-s9se"], tmp_path)
    raw = bytearray(partition(path, 1)); fs = media.ExtFiles(bytes(raw))
    inode = fs.inode(fs.find("etc/init.d/S82dcentrald"))
    first = struct.unpack_from("<I", inode, 40)[0]
    raw[first*4096] ^= 1
    replace_partition(path, 1, bytes(raw), rehash=True, records={"rootfs.ext2": rec(raw)})
    with pytest.raises(ValueError, match="startup source differs"):
        media.prepare_c43_media(path, "am1-s9se", output=tmp_path/"refused")
    assert not (tmp_path/"refused").exists()


def test_extra_daemon_hardlink_cannot_be_hidden_by_rehashing_root(samples, tmp_path):
    path = clone(samples["am1-s9se"], tmp_path)
    raw = bytearray(partition(path, 1)); fs = media.ExtFiles(bytes(raw))
    daemon = fs.find("usr/bin/dcentrald")
    struct.pack_into("<H", raw, fs.table*4096+(daemon-1)*fs.inode_size+26, 3)
    replace_partition(path, 1, bytes(raw), rehash=True, records={"rootfs.ext2": rec(raw)})
    with pytest.raises(ValueError, match="two links|link"):
        media.validate_native_c43_image(path, "am1-s9se")


def test_rehashed_foreign_boot_payload_is_not_authorized_by_manifest(samples, tmp_path):
    path = clone(samples["am1-s9se"], tmp_path)
    fat = tmp_path/"boot.vfat"; fat.write_bytes(partition(path, 0))
    files = media.fat32_files(fat.read_bytes())
    raw = bytearray(files["c43-system.bin"]); raw[-1] ^= 1
    source = tmp_path/"c43-system.bin"; source.write_bytes(raw)
    command("mcopy", "-o", "-i", fat, source, "::/c43-system.bin")
    replace_partition(path, 0, fat.read_bytes(), rehash=True, records={"c43-system.bin": rec(raw)})
    with pytest.raises(ValueError, match="independently pinned C43"):
        media.validate_native_c43_image(path, "am1-s9se")


@pytest.mark.parametrize("offset,raw", [(1082, b"\x02\0"), (1128, bytes(range(16)))])
def test_dirty_or_old_random_uuid_current_data_is_refused(samples, tmp_path, offset, raw):
    current = clone(samples["am1-s9se"], tmp_path)
    with current.open("r+b") as stream:
        stream.seek(media.PARTITIONS[2][0]*512+offset); stream.write(raw)
    with pytest.raises(ValueError, match="geometry/features/state|stable C43 data UUID"):
        media.prepare_c43_media(samples["am1-s9se"], "am1-s9se", operation="update", current_image=current)


def test_actual_update_preserves_populated_data_and_omits_first_use_boot_key(samples, tmp_path):
    current = clone(samples["am1-s9se"], tmp_path)
    old_manifest = Path(str(current)+".manifest.json").read_bytes()
    data = tmp_path/"data.ext4"; data.write_bytes(partition(current, 2))
    command("debugfs", "-w", "-R", "mkdir /dcent", data)
    for name, raw in (("dcentrald.toml", b"[mining]\nenabled=false\n"), ("dcentrald", b"#!/bin/sh\nexit 99\n"),
                      ("dcent/auth.json", b'{"fixture":"retained-only"}\n'), ("dcent/authorized_keys", PUBLIC_KEY)):
        source = tmp_path/Path(name).name; source.write_bytes(raw)
        command("debugfs", "-w", "-R", 'write "'+str(source)+'" /'+name, data)
        command("debugfs", "-w", "-R", "set_inode_field /"+name+" mode "+("0100755" if name == "dcentrald" else "0100600"), data)
    replace_partition(current, 2, data.read_bytes())
    fat = tmp_path/"boot.vfat"; fat.write_bytes(partition(current, 0))
    public = tmp_path/media.OPERATOR_PUBLIC_KEY; public.write_bytes(PUBLIC_KEY)
    command("mcopy", "-i", fat, public, "::/"+media.OPERATOR_PUBLIC_KEY)
    replace_partition(current, 0, fat.read_bytes())
    original = rec(current.read_bytes())
    result = media.prepare_c43_media(samples["am1-s9se"], "am1-s9se", operation="update", current_image=current, output=tmp_path/"updated")
    updated = Path(result["output_image"])
    assert result["data_preserved_byte_exact"] and result["state"] == "new_sd_update_prepared"
    assert partition(updated, 2) == data.read_bytes()
    assert all(partition(updated, index) == partition(samples["am1-s9se"], index) for index in (0, 1))
    assert not media.validate_native_c43_image(updated, "am1-s9se", current_snapshot=True)["operator_public_key_file_present"]
    assert rec(current.read_bytes()) == original and Path(str(current)+".manifest.json").read_bytes() == old_manifest
    supervisor = media.ExtFiles(partition(updated, 1)).read("etc/init.d/S82dcentrald")
    assert b'DAEMON="/data/dcentrald"' not in supervisor and b'DAEMON="/usr/local/bin/dcentrald"' in supervisor


def test_foreign_bm1391_image_cannot_be_relabelled_as_c43(tmp_path):
    workspace = Path(__file__).resolve().parents[3]
    source = workspace/"projects/dcentos/output/bm1391-checkpoint15-reviewed-v1/am1-s15/dcentos-sd.img"
    if not source.is_file(): pytest.skip("held BM1391 candidate unavailable")
    path = clone(source, tmp_path)
    data = manifest(path); data.update(schema=media.SCHEMA, target="am1-s9se-sd-standalone", board_target="am1-s9se")
    for old,new in (("bm1391-system.bin","c43-system.bin"),("bm1391-fabric.itb","c43-fabric.itb")):
        data["artifacts"][new]=data["artifacts"].pop(old)
    Path(str(path)+".manifest.json").write_text(json.dumps(data),encoding="utf-8")
    with pytest.raises(ValueError, match="C43 FAT32 geometry/label"):
        media.validate_native_c43_image(path,"am1-s9se")


def test_cli_exact_c43_parser_reports_missing_input_without_contact(tmp_path, capsys):
    from dcent_toolbox.cli.commands import sdcard
    parser=argparse.ArgumentParser(); sdcard.register(parser.add_subparsers())
    args=parser.parse_args(["sdcard","c43","prepare","--board-target","am1-s9se","--image",str(tmp_path/"missing.img")])
    args.output_format="json"
    assert args.func(args)==2
    result=json.loads(capsys.readouterr().out)["result"]
    assert result["state"]=="refused" and result["device_contact"]=="none"
    with pytest.raises(SystemExit):
        parser.parse_args(["sdcard","c43","prepare","--board-target","am1-s15","--image","missing.img"])


@pytest.mark.asyncio
@pytest.mark.parametrize("target", sorted(media.TARGETS))
async def test_actual_c43_wizard_selects_qualified_image_and_binds_fake_writer(samples, tmp_path, target):
    from dcent_toolbox.tui.widgets.sdcard_wizard import SdCardWizard
    calls=[]
    async def fake_writer(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(success=True, bytes_written=media.IMAGE_BYTES, sha256_match=True, errors=[])
    wizard=SdCardWizard(repo_root=tmp_path,write_sdcard_hook=fake_writer)
    wizard.state.board_key=target; wizard._prime_template_for_board()
    wizard.state.payload={"native_image":str(samples[target])}
    await wizard._run_build.__wrapped__(wizard)
    assert wizard.state.build_result.ok and wizard.state.native_media["qualified_full_candidate"] is True
    wizard.state.write_device="fixture-card"; wizard.state.write_yes=True
    await wizard._run_write.__wrapped__(wizard)
    assert wizard.state.write_result.ok and len(calls)==1
    assert calls[0]["expected_sha256"]==manifest(samples[target])["image_sha256"]
    assert calls[0]["verify"] is True and calls[0]["yes"] is True
