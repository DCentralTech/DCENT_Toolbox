# SPDX-License-Identifier: GPL-3.0-only
"""Offline real filesystem composition and adversarial exact-target checks.

ELF fixtures are non-executed synthetic program tables. Only explicitly scoped
test patches admit their roots; they supply no current native build authority.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import pytest

from dcent_toolbox.core import bm1391_sd_media as media

WORKSPACE = Path(__file__).resolve().parents[3]
SCRIPTS = WORKSPACE / "projects/dcentos/scripts"
ROOT_UUID = "d362a466-39dc-4208-b7fd-203de7d7ad4a"
PUBLIC_KEY = b"ssh-ed25519 "+base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"+bytes(range(32)))+b" fixture-only\n"


def command(*args):
    subprocess.run([str(arg) for arg in args], check=True, capture_output=True)


def synthetic_elf():
    ident = b"\x7fELF\x01\x01\x01"+bytes(9)
    return struct.pack("<16sHHIIIIIHHHHHH", ident, 2, 40, 1, 0x10000, 52, 0, 0x05000000, 52, 32, 1, 0, 0, 0) + struct.pack("<8I", 1, 0, 0x10000, 0x10000, 84, 84, 5, 4096)


def test_arm_loader_checks_reject_header_stub_and_truncated_or_nonexecutable_load():
    with pytest.raises(ValueError, match="complete ARM"):
        media.arm_executable(synthetic_elf()[:64])
    bad_size = bytearray(synthetic_elf()); struct.pack_into("<II", bad_size, 68, 85, 85)
    with pytest.raises(ValueError, match="truncated"):
        media.arm_executable(bad_size)
    no_execute = bytearray(synthetic_elf()); struct.pack_into("<I", no_execute, 76, 4)
    with pytest.raises(ValueError, match="no executable segment"):
        media.arm_executable(no_execute)


def test_operator_provisioning_accepts_only_bounded_public_ed25519_records():
    assert media.operator_public_key(PUBLIC_KEY) == 1
    for invalid in (b"-----BEGIN OPENSSH PRIVATE KEY-----\n", b"ssh-rsa AAAA\n", PUBLIC_KEY*17, b"# comment only\n", b"x"*8193):
        with pytest.raises(ValueError): media.operator_public_key(invalid)


def test_cli_exact_target_and_missing_regular_input_refusal_are_cross_platform(tmp_path, capsys):
    from dcent_toolbox.cli.commands import sdcard
    parser = argparse.ArgumentParser(); sdcard.register(parser.add_subparsers())
    args = parser.parse_args(["sdcard", "bm1391", "prepare", "--board-target", "am1-s15", "--image", str(tmp_path/"missing.img")])
    args.output_format = "json"
    assert args.func(args) == 2
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["state"] == "refused" and result["nand_writes"] is False
    with pytest.raises(SystemExit):
        parser.parse_args(["sdcard", "bm1391", "prepare", "--board-target", "am1-s9", "--image", "missing"])


@pytest.fixture(scope="module")
def samples(tmp_path_factory):
    if sys.platform != "linux" or not all(shutil.which(name) for name in ("mke2fs", "mkfs.vfat", "mcopy", "debugfs", "mkimage", "fdtput")):
        pytest.skip("offline Linux filesystem authoring tools required; never opens a block device")
    sys.path.insert(0, str(SCRIPTS))
    import prepare_bm1391_sd_image as producer
    from test_prepare_bm1391_sd_image import fixture
    try:
        donor = producer.boot_source.held_boot_donor()
    except ValueError as error:
        pytest.skip(str(error))
    if not donor.is_dir():
        pytest.skip("pinned retained S15 boot donor unavailable")
    directory, result = tmp_path_factory.mktemp("bm1391-media"), {}
    for target in media.TARGETS:
        folder = directory/target
        folder.mkdir()
        producer.boot_source.prepare_boot(folder, donor, target)
        root, binaries = fixture(folder)
        for binary in binaries.iterdir(): binary.write_bytes(synthetic_elf())
        producer.prepare_root(root, target, binaries, ROOT_UUID, media.DATA_UUIDS[target], producer.ADMITTED_AM2_BASE_SHA256)
        command("mkfs.vfat", "-F", "32", "-n", "DCENT1391", "-C", folder/"boot.vfat", "65536")
        command("mcopy", "-i", folder/"boot.vfat", *(folder/name for name in media.BOOT_NAMES), "::/")
        command("mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096", "-O", "none,ext_attr,resize_inode,dir_index,filetype,sparse_super,large_file",
                "-L", "DCENT_BM1391_RT", "-U", ROOT_UUID, "-d", root, folder/"rootfs.ext2", "32768")
        command("mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096", "-O", "none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,flex_bg,sparse_super,large_file,uninit_bg,dir_nlink,extra_isize",
                "-L", "DCENT_BM1391_DT", "-U", media.DATA_UUIDS[target], folder/"data.ext4", "16384")
        producer.assemble(folder, target)
        result[target] = folder
    return result


def clone(samples, tmp_path, target="am1-s15"):
    folder = tmp_path/target
    folder.mkdir()
    for name in ("dcentos-sd.img", "dcentos-sd.img.manifest.json"):
        shutil.copyfile(samples[target]/name, folder/name)
    return folder/"dcentos-sd.img"


def manifest(path):
    return json.loads(Path(str(path)+".manifest.json").read_text())


def record(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def rehash(path, replacements=None):
    data = manifest(path)
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024*1024), b""): digest.update(chunk)
    data["image_sha256"] = digest.hexdigest()
    data["artifacts"].update(replacements or {})
    Path(str(path)+".manifest.json").write_text(json.dumps(data))


def replace_partition(path, index, raw, *, rehash_image=True, records=None):
    start, sectors, _kind = media.PARTITIONS[index]
    assert len(raw) == sectors*512
    with path.open("r+b") as handle:
        handle.seek(start*512); handle.write(raw)
    if rehash_image: rehash(path, records)


def reviewed_fixtures(monkeypatch, samples):
    runtime = {name: record(synthetic_elf()) for name in ("dcentrald", "dcentos-init", "dcentos-discovery")}
    monkeypatch.setattr(media, "REVIEWED_RUNTIME_PINS", runtime)
    monkeypatch.setattr(media, "REVIEWED_ROOT_PINS", {target: ({**record((folder/"rootfs.ext2").read_bytes()), "runtime": runtime},)
                                                    for target, folder in samples.items()})


@pytest.mark.parametrize("target", media.TARGETS)
def test_actual_fat_ext2_ext4_and_exact_source_boot_are_independently_verified(samples, target, monkeypatch):
    monkeypatch.setattr(media, "REVIEWED_RUNTIME_PINS", {})
    monkeypatch.setattr(media, "REVIEWED_ROOT_PINS", {})
    result = media.validate_bm1391_image(samples[target], target)
    assert result["independent_boot_and_root_verified"]
    assert result["data_uuid"] == media.DATA_UUIDS[target]
    assert not result["qualified_full_candidate"]
    assert not result["release_authentication_verified"]
    assert result["physical_qualification"] == "pending"


def test_boot_fat_serial_is_surfaced_and_manifest_claims_are_bound(samples, tmp_path):
    """SD-ADV-L2: the VBR serial is surfaced and claim-checked, not pinned.

    Held-era serials are build-time-derived, so no per-target byte pin
    exists; any serial the manifest DOES claim must equal inspection, and
    the assembled manifest (which records it from the actual partition
    bytes) must self-validate.
    """
    assert media.boot_fat_serial((samples["am1-s15"]/"boot.vfat").read_bytes())[:2] == "0x"
    result = media.validate_bm1391_image(samples["am1-s15"], "am1-s15")
    observed = result["boot_fat_serial"]
    assert observed == manifest(samples["am1-s15"]/"dcentos-sd.img").get("boot_fat_serial", observed)
    for field, claimed in (("boot_fat_serial", "0xdeadbeef"), ("root_uuid", "00000000-0000-0000-0000-000000000000")):
        trial = tmp_path / field
        trial.mkdir()
        path = clone(samples, trial)
        data = manifest(path)
        data[field] = claimed
        Path(str(path)+".manifest.json").write_text(json.dumps(data))
        with pytest.raises(ValueError, match="differs from independent inspection"):
            media.validate_bm1391_image(path, "am1-s15")


def test_nonexecuted_header_fixture_cannot_gain_runtime_authority_from_its_manifest(samples, tmp_path, monkeypatch):
    monkeypatch.setattr(media, "REVIEWED_RUNTIME_PINS", {})
    monkeypatch.setattr(media, "REVIEWED_ROOT_PINS", {})
    with pytest.raises(ValueError, match="reviewed current native"):
        media.prepare_bm1391_media(samples["am1-s15"], "am1-s15", output=tmp_path/"refused")
    assert not (tmp_path/"refused").exists()
    with pytest.raises(ValueError, match="complete ARM"):
        media.arm_executable(synthetic_elf()[:64])


def test_actual_ext2_preserves_exact_canonical_daemon_hardlink(samples):
    root = media.ExtFiles((samples["am1-s15"]/"rootfs.ext2").read_bytes())
    daemon = root.find("usr/bin/dcentrald")
    assert daemon == root.find("usr/local/bin/dcentrald")
    assert struct.unpack_from("<H", root.inode(daemon), 26)[0] == 2
    assert root.read("usr/local/bin/dcentrald", expected_links=2) == synthetic_elf()
    with pytest.raises(ValueError, match="protected bounded"):
        root.read("usr/bin/dcentrald")


@pytest.mark.parametrize("defect", ("missing", "wrong-alias", "third-link", "symlink", "other-protected-link"))
def test_rehashed_daemon_alias_and_other_protected_hardlink_defects_refused(samples, tmp_path, defect):
    root = tmp_path/"alias-root.ext2"
    shutil.copyfile(samples["am1-s15"]/"rootfs.ext2", root)
    if defect in ("missing", "wrong-alias", "symlink"):
        command("debugfs", "-w", "-R", "unlink /usr/local/bin/dcentrald", root)
        if defect == "wrong-alias":
            replacement = tmp_path/"old-daemon"; replacement.write_bytes(synthetic_elf())
            command("debugfs", "-w", "-R", 'write "'+str(replacement)+'" /usr/local/bin/dcentrald', root)
        elif defect == "symlink":
            command("debugfs", "-w", "-R", "symlink /usr/local/bin/dcentrald /usr/bin/dcentrald", root)
    elif defect == "third-link":
        command("debugfs", "-w", "-R", "link /usr/bin/dcentrald /usr/bin/foreign-daemon-alias", root)
        # debugfs link is a raw directory edit; update the inode as link(2) does.
        command("debugfs", "-w", "-R", "set_inode_field /usr/bin/dcentrald links_count 3", root)
    else:
        command("debugfs", "-w", "-R", "link /etc/dcentos/board_target /etc/dcentos/foreign-target-alias", root)
        command("debugfs", "-w", "-R", "set_inode_field /etc/dcentos/board_target links_count 2", root)
    with pytest.raises(ValueError, match="canonical daemon paths|protected bounded"):
        media.root_identity(root.read_bytes(), (samples["am1-s15"]/"data.ext4").read_bytes(), "am1-s15")


def test_metadata_target_swap_cannot_relabel_boot_files(samples, tmp_path):
    path = clone(samples, tmp_path)
    data = manifest(path)
    data.update(target="am1-t15-sd-standalone", board_target="am1-t15", data_uuid=media.DATA_UUIDS["am1-t15"])
    Path(str(path)+".manifest.json").write_text(json.dumps(data))
    with pytest.raises(ValueError, match="target-specific BM1391 SD boot"):
        media.validate_bm1391_image(path, "am1-t15")


@pytest.mark.parametrize("defect", ("kernel", "dma"))
def test_rehashed_foreign_kernel_and_weakened_dma_are_refused(samples, tmp_path, defect):
    path = clone(samples, tmp_path)
    fat = tmp_path/"boot.vfat"
    shutil.copyfile(samples["am1-s15"]/"boot.vfat", fat)
    name = "uImage" if defect == "kernel" else "devicetree.dtb"
    changed = tmp_path/name
    shutil.copyfile(samples["am1-s15"]/name, changed)
    if defect == "kernel":
        raw = bytearray(changed.read_bytes()); raw[-1] ^= 1; changed.write_bytes(raw)
    else:
        command("fdtput", "-t", "x", changed, "/reserved-memory/bm1391-dma@f000000", "reg", "f000000", "200000")
    command("mcopy", "-o", "-i", fat, changed, "::/"+name)
    replace_partition(path, 0, fat.read_bytes(), records={name: record(changed.read_bytes()), "boot.vfat": record(fat.read_bytes())})
    with pytest.raises(ValueError, match="boot input differs|watchdog/DMA"):
        media.validate_bm1391_image(path, "am1-s15")


def test_fat_cluster_alias_and_lfn_checksum_corruption_are_refused(samples):
    original = (samples["am1-s15"]/"boot.vfat").read_bytes()
    reserved = struct.unpack_from("<H", original, 14)[0]
    fat_sectors = struct.unpack_from("<I", original, 36)[0]
    at = (reserved+2*fat_sectors)*512
    long_entry = next(pos for pos in range(at, at+512, 32) if original[pos+11] == 0x0f)
    changed = bytearray(original); changed[long_entry+13] ^= 1
    with pytest.raises(ValueError, match="checksum"):
        media.fat32_files(changed)
    short = [pos for pos in range(at, at+512, 32) if original[pos] not in (0, 0xe5) and original[pos+11] not in (0x0f, 0x08)]
    changed = bytearray(original)
    changed[short[1]+20:short[1]+22] = changed[short[0]+20:short[0]+22]
    changed[short[1]+26:short[1]+28] = changed[short[0]+26:short[0]+28]
    with pytest.raises(ValueError, match="ownership|bounds"):
        media.fat32_files(changed)


@pytest.mark.parametrize("defect", (
    "target-config", "high-uid", "foreign-startup", "foreign-session-helper", "extra-root-config",
))
def test_rehashed_root_corruption_is_not_blessed_by_embedded_hashes(samples, tmp_path, monkeypatch, defect):
    reviewed_fixtures(monkeypatch, samples)
    path = clone(samples, tmp_path)
    root = tmp_path/"root.ext2"
    shutil.copyfile(samples["am1-s15"]/"rootfs.ext2", root)
    if defect == "target-config":
        replacement = tmp_path/"foreign.toml"
        replacement.write_bytes(media.ExtFiles((samples["am1-t15"]/"rootfs.ext2").read_bytes()).read("etc/dcentrald.toml"))
        command("debugfs", "-w", "-R", "rm /etc/dcentrald.toml", root)
        command("debugfs", "-w", "-R", 'write "'+str(replacement)+'" /etc/dcentrald.toml', root)
    elif defect == "high-uid":
        raw = bytearray(root.read_bytes()); reader = media.ExtFiles(bytes(raw))
        inode = reader.find("etc/dcentos/board_target")
        struct.pack_into("<H", raw, reader.table*4096+(inode-1)*reader.inode_size+120, 1)
        root.write_bytes(raw)
    elif defect in ("foreign-session-helper", "extra-root-config"):
        replacement = tmp_path/"unexpected"
        replacement.write_text("fixture-only alternate bytes\n")
        if defect == "foreign-session-helper":
            destination = "/usr/libexec/dcentos/dcentrald-session-latch.sh"
            command("debugfs", "-w", "-R", "rm "+destination, root)
        else:
            destination = "/etc/dcentrald-experimental.toml"
        command("debugfs", "-w", "-R", 'write "'+str(replacement)+'" '+destination, root)
    else:
        replacement = tmp_path/"foreign.sh"; replacement.write_text("#!/bin/sh\nexit 0\n")
        command("debugfs", "-w", "-R", 'write "'+str(replacement)+'" /etc/init.d/S99unknown', root)
    replace_partition(path, 1, root.read_bytes(), records={"rootfs.ext2": record(root.read_bytes())})
    if defect == "foreign-startup":
        assert not media.validate_bm1391_image(path, "am1-s15")["qualified_full_candidate"]
        with pytest.raises(ValueError, match="complete root artifact"):
            media.prepare_bm1391_media(path, "am1-s15", output=tmp_path/"never")
    else:
        with pytest.raises(ValueError, match="root config|protected bounded|startup source differs"):
            media.validate_bm1391_image(path, "am1-s15")


def test_prepare_copy_readback_and_existing_output_preservation(samples, tmp_path, monkeypatch):
    reviewed_fixtures(monkeypatch, samples)
    output = tmp_path/"new-image"
    result = media.prepare_bm1391_media(samples["am1-s15"], "am1-s15", output=output)
    assert result["state"] == "new_sd_candidate_prepared"
    assert result["output_image_sha256"] == result["image_sha256"]
    assert not result["data_preserved_byte_exact"]
    before = (output/"toolbox-preparation.json").read_bytes()
    with pytest.raises(ValueError, match="existing images are preserved"):
        media.prepare_bm1391_media(samples["am1-s15"], "am1-s15", output=output)
    assert (output/"toolbox-preparation.json").read_bytes() == before


def test_update_preserves_real_prior_config_auth_and_key_partition_bytes(samples, tmp_path, monkeypatch):
    reviewed_fixtures(monkeypatch, samples)
    current = clone(samples, tmp_path)
    data = tmp_path/"current-data.ext4"
    shutil.copyfile(samples["am1-s15"]/"data.ext4", data)
    command("debugfs", "-w", "-R", "mkdir /dcent", data)
    for name, value in (("dcentrald.toml", b"[mining]\nenabled = false\n"), ("dcentrald", b"#!/bin/sh\nexit 99\n"), ("dcent/authorized_keys", PUBLIC_KEY),
                        ("dcent/auth.json", b'{"fixture":"preserve byte exact"}\n'), ("host-key", b"synthetic fixture key bytes\n")):
        source = tmp_path/Path(name).name; source.write_bytes(value)
        command("debugfs", "-w", "-R", 'write "'+str(source)+'" /'+name, data)
        mode = "0100755" if name == "dcentrald" else "0100600"
        command("debugfs", "-w", "-R", "set_inode_field /"+name+" mode "+mode, data)
    # A clean offline current-card snapshot carries the original immutable
    # release manifest. The mutable data partition legitimately has changed.
    replace_partition(current, 2, data.read_bytes(), rehash_image=False)
    fat = tmp_path/"key-provisioned-boot.vfat"
    shutil.copyfile(samples["am1-s15"]/"boot.vfat", fat)
    before_manifest = manifest(current)
    before_manifest["artifacts"]["boot.vfat"] = record(fat.read_bytes())
    Path(str(current)+".manifest.json").write_text(json.dumps(before_manifest))
    public_file = tmp_path/media.OPERATOR_PUBLIC_KEY; public_file.write_bytes(PUBLIC_KEY)
    command("mcopy", "-i", fat, public_file, "::/"+media.OPERATOR_PUBLIC_KEY)
    replace_partition(current, 0, fat.read_bytes(), rehash_image=False)
    current_before = hashlib.sha256(current.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="SHA256 differs"):
        media.validate_bm1391_image(current, "am1-s15")
    result = media.prepare_bm1391_media(samples["am1-s15"], "am1-s15", operation="update", current_image=current, output=tmp_path/"updated")
    assert result["state"] == "new_sd_update_prepared" and result["data_preserved_byte_exact"]
    assert result["current_image"]["operator_public_key_file_present"]
    assert hashlib.sha256(current.read_bytes()).hexdigest() == current_before
    start = media.PARTITIONS[2][0]*512
    with Path(result["output_image"]).open("rb") as handle:
        handle.seek(start); assert handle.read() == data.read_bytes()
    # Execute only the selector extracted from the actual candidate filesystem.
    # A prior executable remains data; configuration selection stays persistent.
    root = media.ExtFiles((samples["am1-s15"]/"rootfs.ext2").read_bytes())
    supervisor = root.read("etc/init.d/S82dcentrald").decode()
    selector = supervisor.split("select_dcentrald_paths() {", 1)[1].split("\n}", 1)[0]
    # The actual fixed /data paths contain no spaces. Preserve that shell
    # property when remapping only this function into an isolated host fixture.
    with tempfile.TemporaryDirectory(prefix="bm1391-selector-", dir="/tmp") as temporary:
        prior = Path(temporary)
        (prior/"dcentrald").write_bytes(b"#!/bin/sh\nexit 99\n"); (prior/"dcentrald").chmod(0o755)
        (prior/"dcentrald.toml").write_bytes(b"[mining]\nenabled = false\n")
        shell = 'select_dcentrald_paths() {'+selector.replace("/data/", str(prior)+"/")+'\n}\nselect_dcentrald_paths\nprintf "%s\\n%s\\n" "$DAEMON" "$CONFIG"'
        selected = subprocess.run(["sh", "-c", shell], check=True, capture_output=True, text=True).stdout.splitlines()
        assert selected == ["/usr/local/bin/dcentrald", str(prior/"dcentrald.toml")]
    assert not media.validate_bm1391_image(Path(result["output_image"]), "am1-s15", current_snapshot=True)["operator_public_key_file_present"]
    assert manifest(Path(result["output_image"]))["sd_update"]["data_preserved_byte_exact"]


@pytest.mark.parametrize("filename,value", (("unreviewed.txt", b"unexpected file"), (media.OPERATOR_PUBLIC_KEY, b"-----BEGIN OPENSSH PRIVATE KEY-----\n")))
def test_current_snapshot_provisioning_exception_cannot_admit_other_files_or_private_keys(samples, tmp_path, filename, value):
    current = clone(samples, tmp_path)
    fat = tmp_path/"boot.vfat"; shutil.copyfile(samples["am1-s15"]/"boot.vfat", fat)
    extra = tmp_path/filename; extra.write_bytes(value)
    command("mcopy", "-i", fat, extra, "::/"+filename)
    replace_partition(current, 0, fat.read_bytes(), rehash_image=False)
    with pytest.raises(ValueError, match="unknown FAT|only Ed25519"):
        media.validate_bm1391_image(current, "am1-s15", current_snapshot=True)


def test_update_requires_current_same_target_and_clean_data_snapshot(samples, tmp_path, monkeypatch):
    reviewed_fixtures(monkeypatch, samples)
    with pytest.raises(ValueError, match="exact current image"):
        media.prepare_bm1391_media(samples["am1-s15"], "am1-s15", operation="update")
    with pytest.raises(ValueError, match="selected route"):
        media.prepare_bm1391_media(samples["am1-s15"], "am1-s15", operation="update", current_image=samples["am1-t15"])
    current = clone(samples, tmp_path)
    with current.open("r+b") as handle:
        handle.seek(media.PARTITIONS[2][0]*512+1082); handle.write(b"\x02\0")
    with pytest.raises(ValueError, match="geometry/features/state"):
        media.prepare_bm1391_media(samples["am1-s15"], "am1-s15", operation="update", current_image=current)


def test_fresh_template_rejects_hidden_lost_found_contents(samples, tmp_path):
    path = clone(samples, tmp_path)
    data = tmp_path/"populated-lost-found.ext4"
    shutil.copyfile(samples["am1-s15"]/"data.ext4", data)
    source = tmp_path/"payload"; source.write_bytes(b"retained user bytes, not a fresh template")
    command("debugfs", "-w", "-R", 'write "'+str(source)+'" /lost+found/payload', data)
    replace_partition(path, 2, data.read_bytes(), records={"data.ext4": record(data.read_bytes())})
    with pytest.raises(ValueError, match="fresh empty BM1391 lost"):
        media.validate_bm1391_image(path, "am1-s15")
    # Existing observed user data is preserved, including lost+found files.
    assert media.validate_bm1391_image(path, "am1-s15", current_snapshot=True)["current_snapshot"]


def test_current_snapshot_exception_never_skips_immutable_boot_verification(samples, tmp_path):
    current = clone(samples, tmp_path)
    with current.open("r+b") as handle:
        handle.seek(446); handle.write(b"\0")
    with pytest.raises(ValueError, match="MBR/gap"):
        media.validate_bm1391_image(current, "am1-s15", current_snapshot=True)


def test_component_only_files_and_linked_inputs_are_refused(samples, tmp_path):
    partial = tmp_path/"component.img"; partial.write_bytes(b"\0"*1024)
    with pytest.raises(ValueError, match="three-partition image size"):
        media.validate_bm1391_image(partial, "am1-s15")
    linked = tmp_path/"linked.img"; linked.symlink_to(samples["am1-s15"]/"dcentos-sd.img")
    with pytest.raises(ValueError, match="canonical image path"):
        media.validate_bm1391_image(linked, "am1-s15")


def test_cli_registration_routes_exact_target_and_reports_offline_trust(samples, capsys):
    from dcent_toolbox.cli.commands import sdcard
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers()
    sdcard.register(subs)
    args = parser.parse_args(["sdcard", "bm1391", "recovery", "--board-target", "am1-s15", "--image", str(samples["am1-s15"])])
    args.output_format = "json"
    assert args.func is sdcard.run_bm1391 and args.func(args) == 0
    payload = json.loads(capsys.readouterr().out)["result"]
    assert payload["device_contact"] == payload["network_contact"] == "none"
    assert not payload["nand_writes"] and not payload["release_authentication_verified"]
    with pytest.raises(SystemExit):
        parser.parse_args(["sdcard", "bm1391", "prepare", "--board-target", "am1-s9", "--image", "missing"])
    assert parser.parse_args(["sdcard", "guide", "--model", "S9"]).func is sdcard.run_guide
